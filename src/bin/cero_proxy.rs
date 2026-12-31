use std::env;
use std::fs::File;
use std::io::BufReader;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use tokio::io::{copy_bidirectional, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;


const DEFAULT_CERT: &str = "/etc/cero-ve/tls/cert.pem";
const DEFAULT_KEY: &str = "/etc/cero-ve/tls/key.pem";
const CLUSTER_CA_CERT: &str = "/etc/cero-ve/tls/cluster-ca.pem";

#[tokio::main]
async fn main() {
    let bind_addr: SocketAddr = env::var("CERO_PROXY_BIND")
        .unwrap_or_else(|_| "0.0.0.0:8006".into())
        .parse()
        .expect("CERO_PROXY_BIND must be host:port");

    let daemon_addr = env::var("CERO_DAEMON_ADDR").unwrap_or_else(|_| "127.0.0.1:85".into());
    let tls_enabled = env::var("CERO_PROXY_TLS").map(|v| v != "0").unwrap_or(true);
    let allow_http = env::var("CERO_PROXY_ALLOW_HTTP").map(|v| v == "1").unwrap_or(false);
    let cert_path = env::var("CERO_TLS_CERT").unwrap_or_else(|_| DEFAULT_CERT.into());
    let key_path = env::var("CERO_TLS_KEY").unwrap_or_else(|_| DEFAULT_KEY.into());

    let tls_acceptor = if tls_enabled && Path::new(&cert_path).exists() && Path::new(&key_path).exists() {
        match load_tls_acceptor(&cert_path, &key_path) {
            Ok(acc) => Some(acc),
            Err(e) => {
                // Fail closed: never downgrade silently to plaintext HTTP when TLS certs are configured.
                eprintln!("cero-proxy FATAL: failed to load TLS cert/key ({cert_path}, {key_path}): {e}");
                std::process::exit(1);
            }
        }
    } else {
        None
    };

    let listener = TcpListener::bind(bind_addr)
        .await
        .expect("cero-proxy failed to bind");

    let scheme = if tls_acceptor.is_some() { "https" } else { "http" };
    println!(
        "cero-proxy v{} listening on {scheme}://{bind_addr} -> cero-daemon ({daemon_addr})",
        env!("CARGO_PKG_VERSION")
    );

    loop {
        let Ok((stream, peer_addr)) = listener.accept().await else {
            continue;
        };
        let target = daemon_addr.clone();
        let acceptor = tls_acceptor.clone();
        tokio::spawn(async move {
            if let Some(acc) = acceptor {
                // Auto-detect TLS ClientHello (0x16) vs plain HTTP on same port 8006
                let mut first = [0u8; 1];
                if let Ok(Ok(1)) = tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    stream.peek(&mut first),
                )
                .await
                {
                    if first[0] == 0x16 {
                        if let Ok(tls_stream) = acc.accept(stream).await {
                            let mtls = tls_stream
                                .get_ref()
                                .1
                                .peer_certificates()
                                .and_then(|cs| cs.first())
                                .and_then(|c| cero_core::cluster::extract_cert_cn_and_serial(c.as_ref()))
                                .filter(|(_, serial)| !cero_core::cluster::is_cert_serial_revoked(serial));
                            handle_stream(tls_stream, &target, peer_addr, true, false, mtls).await;
                        }
                        return;
                    }
                }
                handle_stream(stream, &target, peer_addr, false, !allow_http && !peer_addr.ip().is_loopback(), None).await;
                return;
            }
            handle_stream(stream, &target, peer_addr, false, false, None).await;
        });
    }
}

fn load_tls_acceptor(cert_path: &str, key_path: &str) -> Result<TlsAcceptor, String> {
    let cert_file = File::open(cert_path).map_err(|e| e.to_string())?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<_> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;

    let key_file = File::open(key_path).map_err(|e| e.to_string())?;
    let mut key_reader = BufReader::new(key_file);
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "No private key found in PEM".to_string())?;

    #[allow(deprecated)]
    let builder = ServerConfig::builder();
    let cfg = if Path::new(CLUSTER_CA_CERT).is_file() {
        let ca_file = File::open(CLUSTER_CA_CERT).map_err(|e| format!("cluster CA open: {e}"))?;
        let mut ca_reader = BufReader::new(ca_file);
        let mut roots = tokio_rustls::rustls::RootCertStore::empty();
        for cert in rustls_pemfile::certs(&mut ca_reader) {
            roots.add(cert.map_err(|e| format!("cluster CA parse: {e}"))?).map_err(|e| format!("cluster CA add: {e}"))?;
        }
        #[allow(deprecated)]
        let verifier = tokio_rustls::rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
            .allow_unauthenticated()
            .build()
            .map_err(|e| format!("mTLS verifier: {e}"))?;
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .map_err(|e| e.to_string())?
    } else {
        builder
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| e.to_string())?
    };
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

async fn handle_stream<S>(
    mut client: S,
    target: &str,
    peer_addr: SocketAddr,
    is_tls: bool,
    redirect_https: bool,
    mtls: Option<(String, String)>,
)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buf = [0u8; 4096];
    let Ok(Ok(n)) = tokio::time::timeout(std::time::Duration::from_secs(15), client.read(&mut buf)).await else {
        return;
    };
    if n == 0 {
        return;
    }

    let head = String::from_utf8_lossy(&buf[..n]);
    let first_line = head.lines().next().unwrap_or("");

    if redirect_https && !is_tls {
        let uri = first_line.split_whitespace().nth(1).unwrap_or("/");
        let host = head
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim().eq_ignore_ascii_case("host").then(|| v.trim())
            })
            .filter(|h| {
                !h.is_empty()
                    && h.len() <= 255
                    && h.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'))
            });
        if let Some(h) = host {
            let clean_uri: String = if uri.starts_with('/') && !uri.starts_with("//") {
                uri.chars().filter(|c| !c.is_ascii_control()).collect()
            } else {
                "/".to_string()
            };
            let resp = format!(
                "HTTP/1.1 301 Moved Permanently\r\nLocation: https://{h}{clean_uri}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = client.write_all(resp.as_bytes()).await;
            let _ = client.shutdown().await;
            return;
        }
    }

    // Ticketed SPICE HTTP CONNECT tunnel: CONNECT <hex-ticket>.spice:<port> HTTP/1.1
    if let Some(spice_ticket) = match_spice_connect(first_line) {
        match lookup_spice_ticket_port(target, &spice_ticket).await {
            Some(port) if (6100..=6600).contains(&port) => {
                match TcpStream::connect(("127.0.0.1", port)).await {
                    Ok(mut spice_up) => {
                        let ok = b"HTTP/1.1 200 Connection Established\r\n\r\n";
                        if client.write_all(ok).await.is_err() {
                            return;
                        }
                        let _ = copy_bidirectional(&mut client, &mut spice_up).await;
                    }
                    Err(_) => {
                        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                    }
                }
            }
            _ => {
                let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
            }
        }
        return;
    }

    // Serve embedded static UI directly from non-root cero-proxy (no-cache for HTML/CSS/JS; cache immutable media/fonts)
    if let Some((ct, body)) = match_static_asset(first_line) {
        let cc = if matches!(ct, "font/woff2" | "image/png") {
            "public, max-age=86400"
        } else {
            "no-store, no-cache, must-revalidate"
        };
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nCache-Control: {cc}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = client.write_all(resp.as_bytes()).await;
        let _ = client.write_all(body).await;
        let _ = client.shutdown().await;
        return;
    }

    let proto = if is_tls { "https" } else { "http" };
    let peer_ip = peer_addr.ip().to_string();
    let mtls_ref = mtls.as_ref().map(|(cn, ser)| (cn.as_str(), ser.as_str()));
    let forward_buf = inject_forwarded_headers(&buf[..n], &peer_ip, proto, mtls_ref);

    // Transparently splice HTTP API, streaming ISO uploads, and WebSockets to cero-daemon
    match TcpStream::connect(target).await {
        Ok(mut upstream) => {
            if upstream.write_all(&forward_buf).await.is_err() {
                return;
            }
            let _ = copy_bidirectional(&mut client, &mut upstream).await;
            let _ = client.shutdown().await;
        }
        Err(_) => {
            let msg = r#"{"error":"cero-daemon (127.0.0.1:85) is not running"}"#;
            let resp = format!(
                "HTTP/1.1 502 Bad Gateway\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
                msg.len()
            );
            let _ = client.write_all(resp.as_bytes()).await;
        }
    }
}

fn inject_forwarded_headers(raw: &[u8], peer_ip: &str, proto: &str, mtls: Option<(&str, &str)>) -> Vec<u8> {
    let Some(pos) = raw.windows(2).position(|w| w == b"\r\n") else {
        return raw.to_vec();
    };
    let hdr_end = raw.windows(4).position(|w| w == b"\r\n\r\n");
    let hdr_slice = &raw[pos..hdr_end.unwrap_or(raw.len())];
    let body_slice = hdr_end.map(|e| &raw[e..]).unwrap_or(&[]);
    let lower = String::from_utf8_lossy(hdr_slice).to_ascii_lowercase();
    let is_upgrade = lower.contains("\r\nupgrade:") || lower.contains("connection: upgrade");
    let has_conn_close = lower.contains("\r\nconnection: close");
    let mut extra = format!("\r\nX-Forwarded-For: {peer_ip}\r\nX-Forwarded-Proto: {proto}");
    if let Some((cn, serial)) = mtls {
        extra.push_str(&format!("\r\nX-Cero-mTLS-CN: {cn}\r\nX-Cero-mTLS-Serial: {serial}"));
    }
    // Always strip client-supplied mTLS identity headers; only proxy-verified certs inject them.
    // Force single-request HTTP/1.1 close on non-upgrade requests so every request gets
    // X-Forwarded-For and closes TLS cleanly without stale keep-alive ERR_TOO_MANY_RETRIES.
    let drop_conn = hdr_end.is_some() && !is_upgrade && !has_conn_close;
    if drop_conn {
        extra.push_str("\r\nConnection: close");
    }
    let s = String::from_utf8_lossy(hdr_slice);
    let filtered: Vec<&str> = s
        .split("\r\n")
        .filter(|l| {
            let ll = l.to_ascii_lowercase();
            !ll.starts_with("x-cero-mtls-") && !(drop_conn && ll.starts_with("connection:"))
        })
        .collect();
    let kept_hdrs = filtered.join("\r\n").into_bytes();
    let mut out = Vec::with_capacity(pos + extra.len() + kept_hdrs.len() + body_slice.len());
    out.extend_from_slice(&raw[..pos]);
    out.extend_from_slice(extra.as_bytes());
    out.extend_from_slice(&kept_hdrs);
    out.extend_from_slice(body_slice);
    out
}

fn match_static_asset(first_line: &str) -> Option<(&'static str, &'static [u8])> {
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let uri = parts.next().unwrap_or("");
    if method != "GET" {
        return None;
    }
    let path = uri.split('?').next().unwrap_or(uri);
    cero_core::web_assets::lookup(path).map(|(ct, body, _)| (ct, body))
}

fn match_spice_connect(first_line: &str) -> Option<String> {
    let mut parts = first_line.split_whitespace();
    let method = parts.next()?;
    let authority = parts.next()?;
    if method != "CONNECT" {
        return None;
    }
    let host = authority.split(':').next()?;
    let ticket = host.strip_suffix(".spice")?;
    if ticket.len() >= 32 && ticket.len() <= 64 && ticket.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(ticket.to_ascii_lowercase())
    } else {
        None
    }
}

async fn lookup_spice_ticket_port(daemon_addr: &str, ticket: &str) -> Option<u16> {
    let mut stream = TcpStream::connect(daemon_addr).await.ok()?;
    let req = format!(
        "GET /internal/spice-ticket/{ticket} HTTP/1.1\r\nHost: {daemon_addr}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.ok()?;
    let mut buf = Vec::with_capacity(512);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(3), stream.read_to_end(&mut buf)).await.ok()?;
    let text = String::from_utf8_lossy(&buf);
    if !text.starts_with("HTTP/1.1 200") && !text.starts_with("HTTP/1.0 200") {
        return None;
    }
    let body = text.split("\r\n\r\n").nth(1)?;
    let v: serde_json::Value = serde_json::from_str(body.trim()).ok()?;
    v.get("port")?.as_u64().and_then(|p| u16::try_from(p).ok())
}

#[cfg(test)]
mod tests {
    use super::inject_forwarded_headers;

    #[test]
    fn injects_forwarded_and_close_except_websocket() {
        let req = b"GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Cero-mTLS-CN: spoof\r\nConnection: keep-alive\r\n\r\n";
        let out = String::from_utf8(inject_forwarded_headers(req, "10.0.0.1", "https", None)).unwrap();
        assert!(out.contains("X-Forwarded-For: 10.0.0.1\r\n"));
        assert!(out.contains("Connection: close\r\n"));
        assert!(!out.to_ascii_lowercase().contains("keep-alive"));
        assert!(!out.contains("spoof"));
        let mtls_out = String::from_utf8(inject_forwarded_headers(req, "10.0.0.2", "https", Some(("node2", "ab12")))).unwrap();
        assert!(mtls_out.contains("X-Cero-mTLS-CN: node2\r\n"));
        assert!(mtls_out.contains("X-Cero-mTLS-Serial: ab12\r\n"));
        assert!(!mtls_out.contains("spoof"));
        let ws = b"GET /ws/shell HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
        let ws_out = String::from_utf8(inject_forwarded_headers(ws, "10.0.0.1", "https", None)).unwrap();
        assert!(ws_out.contains("Connection: Upgrade\r\n"));
        assert!(!ws_out.contains("Connection: close\r\n"));
        let bin = b"POST /upload HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\n\r\n\xff\xfe\x00\x80";
        let bin_out = inject_forwarded_headers(bin, "10.0.0.1", "https", None);
        assert!(bin_out.ends_with(b"\r\n\r\n\xff\xfe\x00\x80"));
    }
}

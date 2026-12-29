#!/usr/bin/env bash
set -euo pipefail

DEB_GLOB="${1:-build/cero-ve-native_*_amd64.deb}"
OUT_DIR="${2:-apt-site}"
APT_DIR="${OUT_DIR}/apt"

mkdir -p "${APT_DIR}"
cp ${DEB_GLOB} "${APT_DIR}/"

(
  cd "${APT_DIR}"
  dpkg-scanpackages -m . /dev/null > Packages
  gzip -k -f Packages
  apt-ftparchive \
    -o APT::FTPArchive::Release::Origin="CeroSphere" \
    -o APT::FTPArchive::Release::Label="Cero VE" \
    -o APT::FTPArchive::Release::Codename="trixie" \
    -o APT::FTPArchive::Release::Architectures="amd64" \
    release . > Release
)

SIGNED="false"
if [ -n "${APT_GPG_KEY_ID:-}" ]; then
  GPG_ARGS=(--batch --yes --armor --local-user "${APT_GPG_KEY_ID}")
  if [ -n "${APT_GPG_PASSPHRASE:-}" ]; then
    GPG_ARGS+=(--pinentry-mode loopback --passphrase "${APT_GPG_PASSPHRASE}")
  fi
  gpg "${GPG_ARGS[@]}" --detach-sign -o "${APT_DIR}/Release.gpg" "${APT_DIR}/Release"
  gpg "${GPG_ARGS[@]}" --clearsign -o "${APT_DIR}/InRelease" "${APT_DIR}/Release"
  gpg --batch --yes --export "${APT_GPG_KEY_ID}" > "${APT_DIR}/cero-ve.gpg"
  SIGNED="true"
elif [ "${REQUIRE_GPG_SIGN:-0}" = "1" ]; then
  echo "ERROR: APT_GPG_KEY_ID is required when REQUIRE_GPG_SIGN=1" >&2
  exit 1
fi

if [ "${SIGNED}" = "true" ]; then
  INSTALL_CMD='curl -fsSL https://cerosphere.github.io/CeroVE/apt/cero-ve.gpg | sudo tee /usr/share/keyrings/cero-ve.gpg >/dev/null
echo "deb [signed-by=/usr/share/keyrings/cero-ve.gpg] https://cerosphere.github.io/CeroVE/apt ./" | sudo tee /etc/apt/sources.list.d/cero-ve.list
sudo apt-get update &amp;&amp; sudo apt-get upgrade -y'
else
  INSTALL_CMD='echo "deb [trusted=yes] https://cerosphere.github.io/CeroVE/apt ./" | sudo tee /etc/apt/sources.list.d/cero-ve.list
sudo apt-get update &amp;&amp; sudo apt-get upgrade -y'
fi

cat <<EOF > "${OUT_DIR}/index.html"
<!doctype html>
<meta charset="utf-8" />
<title>Cero VE Official APT Repository</title>
<body style="font-family:monospace;padding:32px;background:#090d16;color:#f5f7fa;">
  <h1>Cero VE Native APT Repository (Debian 13 Trixie)</h1>
  <p>Signature status: <strong>$([ "${SIGNED}" = "true" ] && echo "GPG-signed" || echo "unsigned (configure APT_GPG_PRIVATE_KEY secret)")</strong></p>
  <pre>${INSTALL_CMD}</pre>
</body>
EOF

echo "APT repo built at ${APT_DIR} (signed=${SIGNED})"

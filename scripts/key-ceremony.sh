#!/usr/bin/env bash
# Sipeed APT signing key ceremony.
#
# Run this INTERACTIVELY as the release operator, from the repo root.
# It creates a dedicated GnuPG home (outside any git repo) holding:
#   - master key: ed25519, certify-only, no expiry  (identity root, keep offline)
#   - signing subkey: ed25519, sign-only, 2 year expiry (rotated via master)
# and exports the PUBLIC keyring into the repo. Private material never enters
# the repo; the script hard-fails if the export contains any secret packet.
set -euo pipefail

GNUPGHOME="${SIPEED_APT_GNUPGHOME:-$HOME/.sipeed-apt-gnupg}"
export GNUPGHOME
UID_STR="Sipeed APT Repository <support@sipeed.com>"
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"

mkdir -p "$GNUPGHOME"
chmod 700 "$GNUPGHOME"

if gpg --list-secret-keys "$UID_STR" >/dev/null 2>&1; then
    echo "A key for '$UID_STR' already exists in $GNUPGHOME — refusing to overwrite." >&2
    exit 1
fi

echo "==> Generating master key (ed25519, certify-only, never expires)."
echo "    Pinentry will prompt for a passphrase: choose one only the operator knows."
gpg --quick-generate-key "$UID_STR" ed25519 cert never

FPR=$(gpg --list-secret-keys --with-colons "$UID_STR" | awk -F: '/^fpr:/ {print $10; exit}')
echo "==> Master fingerprint: $FPR"

echo "==> Adding signing subkey (ed25519, sign-only, 2y expiry)"
gpg --quick-add-key "$FPR" ed25519 sign 2y

gpg --export "$FPR" > "$REPO_ROOT/sipeed-archive-keyring.gpg"
gpg --export --armor "$FPR" > "$REPO_ROOT/sipeed-archive-keyring.asc"

# Hard gate: exported keyring must contain zero private material.
for f in "$REPO_ROOT/sipeed-archive-keyring.gpg" "$REPO_ROOT/sipeed-archive-keyring.asc"; do
    if gpg --list-packets "$f" | grep -qi 'secret'; then
        echo "FATAL: $f contains PRIVATE key material. Deleting exports; do not publish." >&2
        rm -f "$REPO_ROOT/sipeed-archive-keyring.gpg" "$REPO_ROOT/sipeed-archive-keyring.asc"
        exit 1
    fi
done
echo "==> Public keyring exported and verified free of secret packets."

BACKUP="$GNUPGHOME/master-secret-backup.asc"
gpg --export-secret-keys --armor "$FPR" > "$BACKUP"
chmod 600 "$BACKUP"

echo
echo "==> DONE. Next steps for the operator:"
echo "  1. Move $BACKUP to offline storage (and .secret/ copy if desired)."
echo "     It is passphrase-protected but must NOT stay on an online machine long-term."
echo "  2. Record the fingerprint in the repo README: $FPR"
echo "  3. Sign releases with: scripts/publish.py build --key $FPR --gnupghome $GNUPGHOME"
gpg --list-keys "$FPR"

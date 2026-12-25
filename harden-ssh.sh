#!/bin/bash
# Hardens SSH by adding two small files under /etc/ssh. Apple's files are not edited.
# Apply:  sudo bash ~/harden-ssh.sh
# Undo:   sudo bash ~/harden-ssh.sh undo
# Does NOT turn Remote Login on or off.
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
ETC="${HARDEN_TEST_ETC:-/etc}"
MARK="# Added by harden-ssh.sh"
SERVER="$ETC/ssh/sshd_config.d/010-hardening.conf"
CLIENT="$ETC/ssh/ssh_config.d/010-hardening.conf"

if [ "$ETC" = /etc ] && [ "$(id -u)" -ne 0 ]; then echo "Please run this with sudo."; exit 1; fi

# Never touch a file of the same name that this script did not write.
for f in "$SERVER" "$CLIENT"; do
  if [ -e "$f" ] && ! grep -qxF "$MARK" "$f"; then echo "Stopping: $f exists and is not mine."; exit 1; fi
done

if [ "${1:-}" = undo ]; then rm -f "$SERVER" "$CLIENT"; echo "Removed. Apple's defaults are back."; exit 0; fi
[ $# -eq 0 ] || { echo "Usage: sudo bash $0 [undo]"; exit 1; }

TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/server" <<EOF
$MARK
# Only matters if Remote Login is switched on.
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
MaxAuthTries 3
LoginGraceTime 30
X11Forwarding no
AllowAgentForwarding no
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org
MACs hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,umac-128-etm@openssh.com
EOF

cat > "$TMP/client" <<EOF
$MARK
Host *
  HashKnownHosts yes
  KexAlgorithms ^mlkem768x25519-sha256,sntrup761x25519-sha512
  MACs hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256,hmac-sha2-512
EOF

install -m 644 "$TMP/server" "$SERVER"
install -m 644 "$TMP/client" "$CLIENT"

# Check both configs; roll back if either is rejected. Uses a throwaway host key.
ssh-keygen -q -t ed25519 -N "" -f "$TMP/hostkey"
if sshd -t -f "$ETC/ssh/sshd_config" -h "$TMP/hostkey" && ssh -G -F "$ETC/ssh/ssh_config" example.com >/dev/null 2>&1; then
  echo "Done. SSH hardening is in place and both configs are valid."
  sshd -T -f "$ETC/ssh/sshd_config" -h "$TMP/hostkey" | grep -iE '^(permitrootlogin|passwordauthentication|kbdinteractiveauthentication|maxauthtries) '
else
  rm -f "$SERVER" "$CLIENT"; echo "Config check failed, so the changes were removed."; exit 1
fi

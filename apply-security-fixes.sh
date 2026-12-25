#!/bin/bash
# Applies the agreed fixes that need an admin password. Run: sudo bash ~/apply-security-fixes.sh
[ "$(id -u)" -eq 0 ] || { echo "Please run this with sudo."; exit 1; }
PATH=/usr/bin:/bin:/usr/sbin:/sbin
HOME_DIR=/Users/jondoff
BACKUP="$HOME_DIR/security-fix-backups-2026-12-25"
T=/System/Library/Templates/Data/private/etc
step() { echo; echo "== $*"; }
ok()   { if [ "$1" -eq 0 ]; then echo "   done"; else echo "   FAILED (nothing else depends on this)"; fi; }

step "1. Allow printing again (undo: sudo launchctl disable system/org.cups.cupsd)"
launchctl enable system/org.cups.cupsd && launchctl enable system/org.cups.cupsd.notifier; ok $?

step "2. Remove the Bonjour block by reloading Apple's default rules"
pfctl -f /etc/pf.conf 2>/dev/null; ok $?

step "3. SSH hardening (undo: sudo bash ~/harden-ssh.sh undo)"
bash "$HOME_DIR/harden-ssh.sh"; ok $?

step "4. Move the leftover Teams audio driver to the backup folder"
D=/Library/Audio/Plug-Ins/HAL/MSTeamsAudioDevice.driver
if [ -d /Applications/Microsoft\ Teams.app ]; then echo "   skipped: Teams is installed"
elif [ -d "$D" ]; then mv "$D" "$BACKUP/"; ok $?
else echo "   already gone"; fi

step "5. Checks (read-only)"
for f in sudoers sudo_lecture racoon/psk.txt; do
  if cmp -s "$T/$f" "/etc/$f"; then echo "   OK    $f matches Apple's original"; else echo "   LOOK  $f differs from Apple's original"; fi
done
crontab -l -u root >/dev/null 2>&1 && echo "   LOOK  root has scheduled jobs" || echo "   OK    root has no scheduled jobs"
if pfctl -sr 2>/dev/null | grep -qE '5353|mdns'; then echo "   LOOK  Bonjour is still blocked"; else echo "   OK    Bonjour is not blocked"; fi
echo "   Users who can unlock the disk:"; fdesetup list | cut -d, -f1 | sed 's/^/     /'
echo "   Startup security:"; bputil -d 2>/dev/null | grep -iE "security mode|full security|reduced|permissive" | sed 's/^/     /'
echo; echo "Finished. Restart the Mac to complete these changes."

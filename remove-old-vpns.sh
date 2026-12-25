#!/bin/bash
# Removes Tunnelblick and NordVPN. Run: sudo bash ~/remove-old-vpns.sh
# Preview without changing anything: bash ~/remove-old-vpns.sh preview
PATH=/usr/bin:/bin:/usr/sbin:/sbin
U=/Users/jondoff/Library
ITEMS=(
  "/Applications/Tunnelblick.app"
  "/Applications/NordVPN.app"
  "/Library/LaunchDaemons/net.tunnelblick.tunnelblick.tunnelblickd.plist"
  "/Library/LaunchDaemons/com.nordvpn.macos.helper.plist"
  "/Library/PrivilegedHelperTools/com.nordvpn.macos.helper"
  "/Library/Application Support/Tunnelblick"
  "/Library/Extensions/tunnelblick-tap.kext"
  "/Library/Extensions/tunnelblick-tun.kext"
  "$U/Application Support/Tunnelblick"
  "$U/Application Support/com.nordvpn.macos"
  "$U/Preferences/net.tunnelblick.tunnelblick.plist"
  "$U/Preferences/com.nordvpn.macos.plist"
  "$U/Preferences/group.com.nordvpn.macos.firebase.plist"
  "$U/Caches/net.tunnelblick.tunnelblick"
  "$U/Caches/com.nordvpn.macos"
  "$U/Caches/com.crashlytics.data/com.nordvpn.macos"
  "$U/HTTPStorages/net.tunnelblick.tunnelblick"
  "$U/HTTPStorages/com.nordvpn.macos"
)
if [ "${1:-}" = preview ]; then
  for i in "${ITEMS[@]}"; do [ -e "$i" ] && echo "would remove  $i" || echo "not present   $i"; done; exit 0
fi
[ "$(id -u)" -eq 0 ] || { echo "Please run this with sudo."; exit 1; }
if pgrep -xq "Tunnelblick|NordVPN"; then echo "Please quit Tunnelblick and NordVPN first."; exit 1; fi
launchctl bootout system/net.tunnelblick.tunnelblick.tunnelblickd 2>/dev/null
launchctl bootout system/com.nordvpn.macos.helper 2>/dev/null
failed=0
for i in "${ITEMS[@]}"; do
  [ -e "$i" ] || continue
  if rm -rf "$i" 2>/dev/null && [ ! -e "$i" ]; then echo "removed  $i"; else echo "FAILED   $i"; failed=1; fi
done
pkgutil --forget com.nordvpn.macos >/dev/null 2>&1
[ $failed = 0 ] && echo "All removed." || echo "Some items could not be removed."
exit $failed

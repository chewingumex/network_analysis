#!/bin/sh
# Stops macOS from building the Thunderbolt Bridge at startup.
# Gives each Thunderbolt port its own network settings, switched off.
# Wi-Fi is not touched.
# Run:   sudo sh ~/bridge-off.sh
# Undo:  sudo sh ~/bridge-off.sh undo
if [ "$(id -u)" -ne 0 ]; then echo "Please run this with sudo."; exit 1; fi
PATH=/usr/sbin:/usr/bin:/bin
for n in 1 2 3; do
  port="Thunderbolt $n"
  if [ "$1" = "undo" ]; then
    networksetup -removenetworkservice "$port"
  else
    networksetup -listallnetworkservices | grep -qx "\**$port" || networksetup -createnetworkservice "$port" "$port"
    networksetup -setnetworkserviceenabled "$port" off
  fi
done
networksetup -listallnetworkservices

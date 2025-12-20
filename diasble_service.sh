#!/bin/bash

# Check if running as root
if [ "$EUID" -ne 0 ]; then 
  echo "Please run as root (sudo)."
  exit 1
fi

echo "Starting system hardening process..."
echo "------------------------------------"

# List of services to target
# org.cups.cupsd = Printing
# com.apple.smbd = SMB File Sharing (Windows Sharing)
# com.apple.netbiosd = NetBIOS (Legacy Windows Discovery)
# com.apple.rappor = Often related to internal connectivity checks
targets=(
    "system/org.cups.cupsd"
    "system/org.cups.cupsd.notifier"
    "system/com.apple.smbd"
    "system/com.apple.netbiosd"
)

for target in "${targets[@]}"; do
    echo "Processing $target..."

    # 1. Stop the service immediately (Bootout)
    # We ignore errors here in case it's already stopped
    launchctl bootout "$target" 2>/dev/null
    if [ $? -eq 0 ]; then
        echo "  [OK] Stopped running instance."
    else
        echo "  [INFO] Instance was not running or could not be stopped."
    fi

    # 2. Disable the service permanently (Disable)
    # This writes to /var/db/com.apple.xpc.launchd/disabled.plist
    launchctl disable "$target" 2>/dev/null
    
    if [ $? -eq 0 ]; then
        echo "  [OK] Disabled permanently."
    else
        echo "  [ERROR] Failed to disable. SIP may be preventing modification."
    fi
done

echo "------------------------------------"
echo "ADDITIONAL STEPS FOR NETLOGON/FLOW DIVERT:"
echo "Note: The sockets for NETLOGON are owned by PID 1 (launchd)."
echo "Disabling smbd (above) prevents them from answering, but the"
echo "file descriptors may remain visible in lsof due to macOS architecture."
echo ""
echo "Hardening complete. Please reboot to verify persistence."

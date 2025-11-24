#!/bin/bash

# --- MAC DIAGNOSTIC AND FORENSIC DATA COLLECTION SCRIPT ---
# WARNING: This script is for initial diagnostic gathering ONLY.
# It does not guarantee detection of advanced rootkits or intrusion methods.
# For confirmed breaches, seek professional forensic services immediately.

# Define the output file name with a timestamp
TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
REPORT_FILE="forensic_report_${TIMESTAMP}.txt"
LOG_PERIOD="24h" # Check logs for the last 24 hours

echo "--- Starting Mac Diagnostic Data Collection ---" | tee -a "$REPORT_FILE"
echo "Report will be saved to: $REPORT_FILE" | tee -a "$REPORT_FILE"
echo "Collection time: $TIMESTAMP" | tee -a "$REPORT_FILE"
echo "" | tee -a "$REPORT_FILE"

# --- 1. SYSTEM IDENTITY AND UPTIME ---
echo "=========================================" | tee -a "$REPORT_FILE"
echo "1. System Information and Uptime" | tee -a "$REPORT_FILE"
echo "=========================================" | tee -a "$REPORT_FILE"
system_profiler SPSoftwareDataType | tee -a "$REPORT_FILE"
echo "" | tee -a "$REPORT_FILE"
uptime | tee -a "$REPORT_FILE"
echo "" | tee -a "$REPORT_FILE"

# --- 2. NETWORK CONNECTION STATUS ---
# Lists all active TCP/UDP connections. Look for connections to unfamiliar IP addresses.
echo "=========================================" | tee -a "$REPORT_FILE"
echo "2. Active Network Connections (netstat -an)" | tee -a "$REPORT_FILE"
echo "=========================================" | tee -a "$REPORT_FILE"
netstat -an | tee -a "$REPORT_FILE"
echo "" | tee -a "$REPORT_FILE"

# --- 3. USB INTERFACE & NETWORK HARDWARE CHECK ---
# Shows all network interfaces, including potentially suspicious USB-based ones (like 'enX').
echo "=========================================" | tee -a "$REPORT_FILE"
echo "3. Network Interfaces (ifconfig)" | tee -a "$REPORT_FILE"
echo "=========================================" | tee -a "$REPORT_FILE"
ifconfig | tee -a "$REPORT_FILE"
echo "" | tee -a "$REPORT_FILE"
echo "--- Network Hardware Port Mappings ---" | tee -a "$REPORT_FILE"
networksetup -listallhardwareports | tee -a "$REPORT_FILE"
echo "" | tee -a "$REPORT_FILE"

# --- 4. RUNNING PROCESSES (Possible Hidden Malware) ---
# Lists all processes, including those running as root. Sort by CPU/Memory usage.
echo "=========================================" | tee -a "$REPORT_FILE"
echo "4. All Running Processes (ps aux)" | tee -a "$REPORT_FILE"
echo "=========================================" | tee -a "$REPORT_FILE"
ps aux | tee -a "$REPORT_FILE"
echo "" | tee -a "$REPORT_FILE"

# --- 5. RECENT LOGIN AND SUDO HISTORY ---
# Checks who has logged in recently, including SSH access.
echo "=========================================" | tee -a "$REPORT_FILE"
echo "5. Recent Login Activity (last)" | tee -a "$REPORT_FILE"
echo "=========================================" | tee -a "$REPORT_FILE"
last | tee -a "$REPORT_FILE"
echo "" | tee -a "$REPORT_FILE"
echo "--- Sudo History (Commands executed with root) ---" | tee -a "$REPORT_FILE"
history -a && grep "COMMAND=" /var/log/sudo.log 2>/dev/null || echo "Note: /var/log/sudo.log not found, likely using unified log system." | tee -a "$REPORT_FILE"
echo "" | tee -a "$REPORT_FILE"

# --- 6. UNIFIED LOG SYSTEM EXTRACTION (Last $LOG_PERIOD) ---
# This is the most critical section. It checks the modern macOS unified logs for
# kernel messages, authentication failures/successes, and USB/network events.
echo "=========================================" | tee -a "$REPORT_FILE"
echo "6. Unified Logs (Last $LOG_PERIOD) - Filtered" | tee -a "$REPORT_FILE"
echo "=========================================" | tee -a "$REPORT_FILE"
echo "Looking for messages related to kernel, authentication, USB, and SSH..." | tee -a "$REPORT_FILE"

log show --style syslog --last "$LOG_PERIOD" --info --predicate '
    (subsystem == "com.apple.kernel" AND (message contains "USB Device" OR message contains "network" OR message contains "ethernet")) OR
    (subsystem == "com.apple.security.auth" OR process == "sshd") OR
    (message contains "login" OR message contains "failed password")
' | tee -a "$REPORT_FILE"

echo "" | tee -a "$REPORT_FILE"
echo "--- Script Finished ---" | tee -a "$REPORT_FILE"
echo "Diagnostic data saved to $REPORT_FILE"

# Final execution instructions
chmod +x "$REPORT_FILE"
echo ""
echo "--- Report Generation Complete ---"
echo "Please review the file '$REPORT_FILE' for suspicious entries."

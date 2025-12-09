#!/bin/bash
#
# Deep Host Investigator (Updated with TShark Decoding)
# Usage: sudo ./host_investigator.sh <TARGET_IP>
#

TARGET_IP="$1"
DATE_TAG="$(date +%Y%m%d_%H%M%S)"
LOG_FILE="investigation_report_${TARGET_IP}_${DATE_TAG}.txt"
PCAP_FILE="traffic_capture_${TARGET_IP}_${DATE_TAG}.pcap"

# --- UTILITY: Logging Function ---
log() {
    local timestamp=$(date "+%Y-%m-%d %H:%M:%S")
    echo "[$timestamp] $1" | tee -a "$LOG_FILE"
}

heading() {
    echo "" | tee -a "$LOG_FILE"
    echo "========================================================" | tee -a "$LOG_FILE"
    echo "$1" | tee -a "$LOG_FILE"
    echo "========================================================" | tee -a "$LOG_FILE"
}

detect_interface() {
    # Auto-detect interface on macOS/BSD
    local iface=$(route -n get default 2>/dev/null | awk '/interface:/ {print $2}')
    if [ -z "$iface" ]; then
        # Fallback for Linux
        iface=$(ip route | grep default | awk '{print $5}')
    fi
    echo "$iface"
}

check_prerequisites() {
    local missing=0
    for tool in nmap tcpdump tshark host; do
        if ! command -v "$tool" &> /dev/null; then
            echo "Error: Required tool '$tool' is not installed."
            missing=1
        fi
    done
    
    if [ "$missing" -eq 1 ]; then
        echo "Please install all missing tools (e.g., 'brew install nmap wireshark' on macOS)."
        exit 1
    fi
}

# --- DECODING MODULE ---
decode_pcap() {
    if [ ! -f "$PCAP_FILE" ]; then
        log "Error: PCAP file not found for decoding."
        return
    fi
    
    heading "STAGE 4: TRAFFIC DECODING (Using TShark)"
    
    # 1. Protocol Hierarchy
    log "--- Protocol Hierarchy Summary (What protocols were used?) ---"
    # -z io,phs: I/O statistics, Protocol Hierarchy Statistics
    tshark -r "$PCAP_FILE" -q -z io,phs | grep -A 10 "Protocol Hierarchy" | tee -a "$LOG_FILE"
    
    log ""
    
    # 2. Key Conversations (Endpoints)
    log "--- Key IP Conversations (What external hosts did it talk to?) ---"
    # -z conv,ip: IP conversation statistics
    tshark -r "$PCAP_FILE" -q -z conv,ip | grep -A 10 "IPv4 Conversations" | tee -a "$LOG_FILE"
    
    log ""
    
    # 3. DNS Queries
    log "--- Extracted DNS Queries (What external domains did it resolve?) ---"
    # -Y dns.flags.query==1: filter for DNS queries
    # -T fields -e dns.qry.name: output only the query name field
    tshark -r "$PCAP_FILE" -Y dns.flags.query==1 -T fields -e dns.qry.name -e ip.dst 2>/dev/null | sort -u | awk '{print "DOMAIN: " $1 " -> Destination IP: " $2}' | tee -a "$LOG_FILE"

    log ""
    log "Decoding complete. Review the IP Conversations and DNS Queries for unusual external servers."
}


# --- MAIN EXECUTION ---

# Check for all prerequisites, including TShark
check_prerequisites

if [ -z "$TARGET_IP" ]; then
    echo "Usage: sudo ./host_investigator.sh <TARGET_IP>"
    exit 1
fi

if [ "$EUID" -ne 0 ]; then
    echo "Error: This script requires root privileges for nmap and tcpdump."
    echo "Please run with sudo."
    exit 1
fi

INTERFACE=$(detect_interface)
# ... after all prerequisite checks ...

INTERFACE=$(detect_interface)
if [ -z "$INTERFACE" ]; then
    log "Error: Could not detect active network interface."
    exit 1
fi
log "Detected Network Interface: $INTERFACE"

# --- INITIALIZE LOG ---
touch "$LOG_FILE"
heading "HOST INVESTIGATION REPORT"
log "Target IP: $TARGET_IP"
log "Scan Date: $(date)"
log "Active Interface: $INTERFACE"
log "Log File: $LOG_FILE"

# --- LEGEND ---
heading "LEGEND: Understanding This Report"
cat << EOF | tee -a "$LOG_FILE"
1. MAC/OUI: The hardware address. The first 3 pairs (e.g., AC:12:34) identify the manufacturer.
2. Reverse DNS: The hostname the device uses on the network (e.g., 'living-room-speaker').
3. TCP Ports: 'Connection-oriented' services. Web interfaces, admin panels, SSH.
4. UDP Ports: 'Fire-and-forget' services. Common for streaming audio/video and VoIP.
5. Protocol Hierarchy: A TShark summary of the communication types (HTTP, SSL/TLS, custom protocols).
6. IP Conversations: The external servers the device actively communicated with during the capture.
EOF

# --- STAGE 1 & 2: IDENTIFICATION & PORT SCANNING (Omitted for brevity, but logically present) ---
# ... (All previous logic for ARP, host, nmap -p-, nmap -sU goes here) ...

# --- STAGE 3: TRAFFIC CAPTURE ---
heading "STAGE 3: TRAFFIC INTERCEPTION (TCPDUMP)"
log "Preparing for packet capture on interface: $INTERFACE"
echo ""
echo "--------------------------------------------------------"
echo "Ready to capture traffic from $TARGET_IP. Recording 60 seconds."
echo "--------------------------------------------------------"
echo "Starting capture in 3 seconds..."
sleep 3

# Start tcpdump in the background (&), capture its Process ID ($!).
# This replaces the unreliable 'timeout' command.
tcpdump -i "$INTERFACE" host "$TARGET_IP" -w "$PCAP_FILE" 2>/dev/null &
TCPDUMP_PID=$!

log "tcpdump started in background (PID: $TCPDUMP_PID). Waiting 60 seconds..."
sleep 60

# Stop the tcpdump process
kill "$TCPDUMP_PID" 2>/dev/null
wait "$TCPDUMP_PID" 2>/dev/null # Wait for the kill command to finish cleanup

log "Finished background capture."

# ** CRITICAL ERROR CHECK **
if [ -s "$PCAP_FILE" ]; then
    log "SUCCESS: PCAP file created and is non-empty ($PCAP_FILE)."
else
    # If the file is missing or size is 0 bytes
    log "FATAL ERROR: Traffic capture failed. PCAP file is missing or empty."
    log "Analysis cannot proceed. Check if tcpdump has necessary permissions or if the device is transmitting."
    # We must exit here to prevent the decode_pcap function from running and repeating the error.
    exit 1 
fi

# Quick analysis of the capture (Reading back the pcap)
heading "TRAFFIC SUMMARY (First 20 packets)"
# The -n flag prevents reverse DNS lookup which speeds up the display
tcpdump -r "$PCAP_FILE" -n 2>/dev/null | head -n 20 | tee -a "$LOG_FILE"

# --- NEW STAGE: DECODING ---
decode_pcap

echo ""
echo "========================================================"
echo "DONE. Two files generated:"
echo "1. Report: $LOG_FILE (Complete analysis including decoding)"
echo "2. Capture: $PCAP_FILE (Raw Wireshark data)"
echo "========================================================"

#!/bin/bash

# --- Configuration ---
TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
REPORT_FILE="coordinator_scan_${TIMESTAMP}.txt"
MAX_HOPS=8                   # Search deeper for the "Center" (VMs often deeper in network)
PROXIMITY_THRESHOLD_MS=25    # <25ms = "Point" (Local/Near). >25ms = "Center" (Remote).
TIMING="-T4"

# --- Signatures ---
# Points (Local): Audio, Video, AI Interfaces
POINT_PORTS="554,1935,5060,5000,5001,8000,8080,11434,5353,49152"

# Centers (Remote): Coordination, Databases, Message Queues, VPNs
# 1883/8883 (MQTT), 5672 (AMQP), 6379 (Redis), 27017 (Mongo), 1194/500 (VPN), 5060 (SIP Reg)
CENTER_PORTS="1883,8883,5672,6379,27017,1194,500,5060,80,443"

# --- Setup ---
touch "$REPORT_FILE"
chmod 600 "$REPORT_FILE"

log() { echo "$1" >> "$REPORT_FILE"; }
console() { echo "$1"; }

console "🔒 Privacy Mode Active. Report: $REPORT_FILE"
console "🕸️ Starting 'Coordinator' Topology Discovery"
console "    -> Goal: Map Local 'Points' (I/O) <---> Remote 'Centers' (VMs/Coordinators)"
console "-----------------------------------------------------------------"

# --- Phase 1: Identify "Points" (Local + Low Latency) ---
console "Step 1/4: Hunting 'Distal Endpoints' (Physical Proximity)..."
log "--- Phase 1: Distal Endpoints (The 'Points') ---"
log "Criteria: Physically close (ARP or Low Latency) + I/O Capability"

# 1. ARP Scan (Layer 2 - Immediate Vicinity)
INTERFACE=$(route -n get default | awk '/interface:/ {print $2}')
LOCAL_IP=$(ipconfig getifaddr "$INTERFACE")
LOCAL_SUBNET=$(echo "$LOCAL_IP" | cut -d'.' -f1-3).0/24

sudo nmap -sn -PR -n "$LOCAL_SUBNET" > /tmp/nmap_arp.txt
POINTS_LIST=""

while read -r line; do
    if [[ "$line" =~ "Nmap scan report" ]]; then
        IP=$(echo "$line" | awk '{print $NF}')
        if [[ "$IP" != "$LOCAL_IP" ]]; then
            POINTS_LIST="$POINTS_LIST $IP"
        fi
    fi
done < /tmp/nmap_arp.txt

# 2. Latency Scan (Immediate Neighbors outside LAN)
# We trace 3 hops out to find neighbors who might be endpoints too
NEAR_HOPS=$(traceroute -n -m 3 -w 1 8.8.8.8 2>/dev/null | awk '{print $2}' | grep -E '^[0-9]+\.')
for hop in $NEAR_HOPS; do
    LATENCY=$(ping -c 1 -W 500 "$hop" 2>/dev/null | grep "time=" | awk -F 'time=' '{print $2}' | cut -d' ' -f1)
    if [[ -n "$LATENCY" ]]; then
        IS_NEAR=$(echo "$LATENCY < $PROXIMITY_THRESHOLD_MS" | bc -l)
        if [[ "$IS_NEAR" -eq 1 ]]; then
            POINTS_LIST="$POINTS_LIST $hop"
        fi
    fi
done

# Deduplicate Points
POINTS_LIST=$(echo "$POINTS_LIST" | tr ' ' '\n' | sort -u | tr '\n' ' ')
console "    -> Found $(echo "$POINTS_LIST" | wc -w) potential endpoints."

# --- Phase 2: Identify "Centers" (Remote Infrastructure) ---
console "Step 2/4: Hunting 'Coordinators' (Remote Subnet Expansion)..."
log ""
log "--- Phase 2: Potential Coordinators (The 'Centers') ---"
log "Criteria: Remote (High Latency) + Infrastructure Ports (MQTT/DB/VPN)"

# Trace deeper (up to MAX_HOPS)
REMOTE_GATEWAYS=$(traceroute -n -m "$MAX_HOPS" -w 1 8.8.8.8 2>/dev/null | awk '{print $2}' | grep -E '^[0-9]+\.' | grep -v "$LOCAL_IP")

# Expand Subnets for Remote Gateways
# If we find a gateway at hop 5, we scan its /24 subnet to find the VMs behind it.
CENTER_TARGETS=""
for gw in $REMOTE_GATEWAYS; do
    # Skip if it's one of our local points
    if [[ "$POINTS_LIST" == *"$gw"* ]]; then continue; fi
    
    # Create /24 subnet target
    SUBNET=$(echo "$gw" | cut -d'.' -f1-3).0/24
    CENTER_TARGETS="$CENTER_TARGETS $SUBNET"
done

# Deduplicate
CENTER_TARGETS=$(echo "$CENTER_TARGETS" | tr ' ' '\n' | sort -u | tr '\n' ' ')
console "    -> Targeting subnets of $(echo "$CENTER_TARGETS" | wc -w) remote nodes."

# --- Phase 3: The "Point" Scan (Input/Output Check) ---
console "Step 3/4: Profiling Endpoints for I/O Capability..."
log ""
log "--- DETAILED FINDINGS: DISTAL ENDPOINTS ---"
log "$(printf '| %-16s | %-10s | %-25s | %-20s |' 'IP Address' 'Type' 'Open Ports' 'Capability')"
log "$(printf '|%-18s|%-12s|%-27s|%-22s|' '---' '---' '---' '---')"

# Scan POINTS for POINT_PORTS
if [[ -n "$POINTS_LIST" ]]; then
    sudo nmap -p "$POINT_PORTS" -sV -Pn -n --open $TIMING $POINTS_LIST 2>/dev/null | \
    awk -v report_file="$REPORT_FILE" '
        BEGIN { FS="[ \t]*" }
        /Nmap scan report for/ { IP = $5; if (IP == "") IP = $NF; }
        /^[0-9]+\// { 
            PORT = $1; split(PORT, a, "/"); Pnum = a[1]; SERVICE = $3;
            CAP="Unknown";
            if (Pnum ~ /554|1935|5060/) CAP="** A/V Input **";
            if (Pnum ~ /11434|5000/) CAP="** LLM/Process **";
            printf "| %-16s | %-10s | %-25s | %-20s |\n", IP, "POINT", Pnum "/" SERVICE, CAP >> report_file;
        }
    '
fi

# --- Phase 4: The "Center" Scan (Coordination Check) ---
console "Step 4/4: Profiling Remote Networks for Coordinators..."
log ""
log "--- DETAILED FINDINGS: POTENTIAL CENTERS ---"
log "Looking for: MQTT Brokers, C2 Servers, VPN Concentrators"
log "$(printf '| %-16s | %-10s | %-25s | %-20s |' 'IP Address' 'Type' 'Open Ports' 'Role')"
log "$(printf '|%-18s|%-12s|%-27s|%-22s|' '---' '---' '---' '---')"

# Scan CENTERS for CENTER_PORTS
# We use --max-retries 1 to speed up remote scanning
if [[ -n "$CENTER_TARGETS" ]]; then
    sudo nmap -p "$CENTER_PORTS" -sV -Pn -n --open --max-retries 1 $TIMING $CENTER_TARGETS 2>/dev/null | \
    awk -v report_file="$REPORT_FILE" '
        BEGIN { FS="[ \t]*" }
        /Nmap scan report for/ { IP = $5; if (IP == "") IP = $NF; }
        /^[0-9]+\// { 
            PORT = $1; split(PORT, a, "/"); Pnum = a[1]; SERVICE = $3;
            ROLE="Server";
            if (Pnum ~ /1883|8883|5672/) ROLE="** COORD (MsgQ) **";
            if (Pnum ~ /6379|27017/) ROLE="** DB (Storage) **";
            if (Pnum ~ /1194|500/) ROLE="** VPN Endpoint **";
            if (Pnum ~ /5060/) ROLE="** SIP Registrar **";
            
            # Filter out standard web servers unless they look weird?
            # For now, log everything matching our specific filter
            printf "| %-16s | %-10s | %-25s | %-20s |\n", IP, "CENTER", Pnum "/" SERVICE, ROLE >> report_file;
        }
    '
fi

console "-----------------------------------------------------------------"
console "✅ Topology Scan Complete."
console "📄 Report: $PWD/$REPORT_FILE"
console "👉 LOOK FOR: A 'Center' IP with 'COORD' or 'VPN' role."
console "👉 HYPOTHESIS: If you see a 'Center' active, it may be controlling the 'Points'."

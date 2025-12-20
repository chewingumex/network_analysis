#!/bin/bash

# --- Configuration ---
TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
REPORT_FILE="hybrid_scan_${TIMESTAMP}.txt"
MAX_HOPS=6                  # Scan radius
PROXIMITY_THRESHOLD_MS=20   # Latency threshold: <20ms = "Physically Close"
TIMING="-T4"                # Nmap timing

# --- Setup ---
touch "$REPORT_FILE"
chmod 600 "$REPORT_FILE"

log() { echo "$1" >> "$REPORT_FILE"; }
console() { echo "$1"; }

console "🔒 Privacy Mode Active. Report: $REPORT_FILE"
console "🔎 Hybrid Discovery: Local ARP (Hop 0) + Remote Latency (Hops 1-$MAX_HOPS)"
console "    -> Target: Identifying 'Physically Near' instances (Hidden or Routed)"
console "-----------------------------------------------------------------"

# --- Step 1: Hop 0 - The "Dark" Local Scan (ARP) ---
console "Step 1/4: Scanning Local Segment (Hop 0) via ARP..."
log "--- Hop 0: Local Physical Layer (ARP) ---"
log "Note: These devices are ON YOUR LAN, even if they block Ping/Ports."

INTERFACE=$(route -n get default | awk '/interface:/ {print $2}')
LOCAL_IP=$(ipconfig getifaddr "$INTERFACE")
LOCAL_SUBNET=$(echo "$LOCAL_IP" | cut -d'.' -f1-3).0/24

# ARP Scan (Bypasses VPN/Firewalls on local LAN)
sudo nmap -sn -PR -n "$LOCAL_SUBNET" > /tmp/nmap_arp.txt

# Parse ARP Results
LOCAL_TARGETS=""
while read -r line; do
    if [[ "$line" =~ "Nmap scan report" ]]; then
        IP=$(echo "$line" | awk '{print $NF}')
        LOCAL_TARGETS="$LOCAL_TARGETS $IP"
    elif [[ "$line" =~ "MAC Address" ]]; then
        MAC=$(echo "$line" | awk '{print $3}')
        VENDOR=$(echo "$line" | cut -d'(' -f2 | tr -d ')')
        log "Local Device: $IP | MAC: $MAC ($VENDOR) | Status: PHYSICALLY PRESENT"
    fi
done < /tmp/nmap_arp.txt

# --- Step 2: Hops 1-6 - Remote Proximity (Latency) ---
console "Step 2/4: Tracing Extended Radius (Hops 1-$MAX_HOPS)..."
log ""
log "--- Remote Hops 1-$MAX_HOPS: Proximity Check ---"
log "Criterion: Latency < $PROXIMITY_THRESHOLD_MS ms implies Physical Proximity."

DESTINATION="8.8.8.8"
REMOTE_TARGETS=""

# Traceroute to find the IP of the routers at each hop
HOP_IPS=$(traceroute -n -m "$MAX_HOPS" -w 1 "$DESTINATION" 2>/dev/null | awk '{print $2}' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' | grep -v "$LOCAL_IP")

i=1
for hop in $HOP_IPS; do
    # Skip Gateway if it was already caught in ARP scan
    if [[ "$hop" != "$LOCAL_IP" ]]; then
        # Measure Latency (Ping)
        LATENCY=$(ping -c 1 -W 500 "$hop" 2>/dev/null | grep "time=" | awk -F 'time=' '{print $2}' | cut -d' ' -f1)
        
        # Determine if "Physically Close" based on speed
        if [[ -n "$LATENCY" ]]; then
            IS_NEAR=$(echo "$LATENCY < $PROXIMITY_THRESHOLD_MS" | bc -l)
            if [[ "$IS_NEAR" -eq 1 ]]; then
                STATUS="[NEARBY] ${LATENCY}ms (Likely Neighborhood/ISP Node)"
                REMOTE_TARGETS="$REMOTE_TARGETS $hop" # Add to deep scan list
            else
                STATUS="[DISTANT] ${LATENCY}ms (Cloud/Backbone)"
                # We typically DO NOT deep scan distant nodes to avoid ISP flags, 
                # but if you want to scan them anyway, uncomment the next line:
                # REMOTE_TARGETS="$REMOTE_TARGETS $hop"
            fi
        else
            STATUS="[NO REPLY] (Firewalled)"
        fi
        log "Hop $i: $hop | $STATUS"
    fi
    ((i++))
done

console "    -> Identified $(echo $REMOTE_TARGETS | wc -w) physically near remote hops."

# --- Step 3: mDNS Leak Check (All Hops) ---
# Note: mDNS usually doesn't cross hops, but we check just in case of weird bridging.
console "Step 3/4: Checking for Multicast Leaks..."
log ""
log "--- mDNS Services (Multicast Leaks) ---"
SERVICE_TYPES=("_airplay._tcp." "_raop._tcp." "_googlecast._tcp." "_http._tcp." "_ssh._tcp.")
for service in "${SERVICE_TYPES[@]}"; do
    timeout 3 dns-sd -B "$service" local 2>/dev/null | grep "Add" | awk '{print "FOUND: " $4 " " $5}' >> "$REPORT_FILE"
done

# --- Step 4: Deep Hybrid Scan ---
console "Step 4/4: Deep Scanning LOCAL + NEARBY REMOTE Targets..."
# Combine Local ARP targets + Remote Low-Latency targets
ALL_TARGETS="$LOCAL_TARGETS $REMOTE_TARGETS"

# Generate Port List (Critical + 10% Random)
SCAN_PORTS=$(python3 -c "
import random
critical = [22, 23, 80, 443, 554, 631, 3389, 5000, 5001, 5060, 5353, 8000, 8080, 8443, 11434, 49152]
pool = random.sample(range(1025, 65535), 6500) # ~10% of high ports
print(','.join(map(str, sorted(list(set(critical + pool))))))
")

log ""
log "--- Deep Service Scan (Resilient Mode) ---"
log "Targets: Local (ARP-verified) + Remote (Low-Latency)"
log "$(printf '| %-16s | %-10s | %-6s | %-25s | %-20s |' 'IP Address' 'Location' 'Port' 'Service' 'Suspicion')"
log "$(printf '|%-18s|%-12s|%-8s|%-27s|%-22s|' '---' '---' '---' '---' '---')"

# Scan
sudo nmap -sT -p "$SCAN_PORTS" -sV -Pn -n --open $TIMING $ALL_TARGETS 2>/dev/null | \
awk -v report_file="$REPORT_FILE" -v local_subnet="$LOCAL_SUBNET" '
    BEGIN { FS="[ \t]*" }
    /Nmap scan report for/ { 
        IP = $5; if (IP == "") IP = $NF; 
        
        # Classify Location based on Subnet
        # Simple string match for local subnet prefix
        split(local_subnet, a, "."); prefix = a[1]"."a[2]"."a[3];
        if (index(IP, prefix) == 1) LOCATION="LOCAL"; else LOCATION="REMOTE";
    }
    /^[0-9]+\// { 
        PORT = $1; split(PORT, a, "/"); Pnum = a[1];
        SERVICE = $3;
        VERSION = ""; for (i=4; i<=NF; i++) VERSION = VERSION " " $i;
        
        SUSPICION="-";
        if (Pnum ~ /11434|5000|8000|8080/) SUSPICION="** LLM/AI **";
        else if (Pnum ~ /554|5060|3689/) SUSPICION="** A/V STREAM **";
        else if (Pnum ~ /22|23/) SUSPICION="Remote Admin";
        
        printf "| %-16s | %-10s | %-6s | %-25s | %-20s |\n", IP, LOCATION, Pnum, substr(VERSION, 1, 23), SUSPICION >> report_file;
    }
'

console "-----------------------------------------------------------------"
console "✅ Discovery Complete."
console "📄 Report: $PWD/$REPORT_FILE"

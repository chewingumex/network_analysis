#!/bin/bash

# --- Configuration ---
TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
REPORT_FILE="scan_report_${TIMESTAMP}.txt"
BROWSE_TIME=4                # Duration for mDNS scan
DESTINATION="8.8.8.8"        # Traceroute target
MAX_HOPS=6                   # Increased to 6 Hops
RANDOM_PERCENT=10            # Percentage of port space to scan (approx 10%)

# Nmap Timing Template (Adjust to -T3 if network is unstable)
TIMING="-T4" 

# --- Privacy & Setup ---
echo "--- Initialization ---"

# Check for Python3 (needed for random port generation on macOS)
if ! command -v python3 &> /dev/null; then
    echo "Error: 'python3' is required to generate the random port list. Please install it."
    exit 1
fi

if ! command -v nmap &> /dev/null; then
    echo "Error: 'nmap' is not installed. Please install it."
    exit 1
fi

touch "$REPORT_FILE"
chmod 600 "$REPORT_FILE"

log() { echo "$1" >> "$REPORT_FILE"; }
console() { echo "$1"; }

console "🔒 Privacy Mode: Active. Detailed IP data saved to $REPORT_FILE."
console "🔎 Starting Deep Multi-Hop Discovery (6 Hops, 10% Random Sampling)..."
console "-----------------------------------------------------------------"

# --- Port List Generation ---
console "Step 1/5: Generating randomized target port list (Obscure + Common)..."

# 1. Critical LLM & Audio Ports
CRITICAL_PORTS="11434,5000,5001,8000,8080,554,3689,5060,1935,6667,631"

# 2. Python script to generate: 
#    - All system ports (1-1024)
#    - ~6500 random ports from 1025-65535
SCAN_PORTS=$(python3 -c "
import random
# Always include system ports
ports = list(range(1, 1025))
# Add critical ports
critical = [11434, 5000, 5001, 8000, 8080, 554, 3689, 5060, 1935, 6667, 631]
ports.extend(critical)
# Calculate 10% of total space approx 6500 ports
# We select from the ephemeral/user range
random_pool = random.sample(range(1025, 65536), 6500)
ports.extend(random_pool)
# Deduplicate and sort
unique_ports = sorted(list(set(ports)))
print(','.join(map(str, unique_ports)))
")

PORT_COUNT=$(echo "$SCAN_PORTS" | tr ',' '\n' | wc -l)
log "Targeting $PORT_COUNT distinct ports (System + Critical + 10% Random Obscure)."
console "✅ Target Port List Created: $PORT_COUNT unique ports selected."

# --- Phase 1: Network Topology ---
console "Step 2/5: Mapping Local Network Topology..."

GATEWAY_IP=$(route -n get default | awk '/gateway:/ {print $2}')
INTERFACE=$(route -n get default | awk '/interface:/ {print $2}')
LOCAL_IP=$(ipconfig getifaddr "$INTERFACE")

if [ -z "$GATEWAY_IP" ] || [ -z "$LOCAL_IP" ]; then
    console "Error: Network mapping failed."
    exit 1
fi

LOCAL_SUBNET=$(echo "$LOCAL_IP" | cut -d'.' -f1-3).0/24

log "--- Network Topology ---"
log "Gateway IP: $GATEWAY_IP"
log "Local Subnet: $LOCAL_SUBNET"
log "------------------------"

# --- Phase 2: Trace Remote Hops (6 Hops) ---
console "Step 3/5: Tracing Remote Hops (Limit: $MAX_HOPS)..."

TARGETS=("$LOCAL_SUBNET")
# Traceroute logic
HOP_IPS=$(traceroute -n -m "$MAX_HOPS" -w 1 "$DESTINATION" 2>/dev/null | awk '{print $2}' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' | grep -v "$LOCAL_IP")

i=1
for hop in $HOP_IPS; do
    if [[ "$hop" != "$GATEWAY_IP" && "$hop" != "$LOCAL_IP" ]]; then
        TARGETS+=("$hop")
        log "Discovered Remote Hop #$i: $hop"
        ((i++))
    fi
done

TARGET_STRING="${TARGETS[*]}"
log "Scan Targets: $TARGET_STRING"
log ""

# --- Phase 3: mDNS Discovery ---
console "Step 4/5: Scanning mDNS (Bonjour) Services..."
log "--- Phase 3: mDNS Service Discovery ---"
log "$(printf '| %-20s | %-25s | %-30s | %-15s | %-15s |' 'Service Type' 'Instance Name' 'Host/IP' 'Port' 'Audio/Cloud')"
log "$(printf '|%-22s|%-27s|%-32s|%-17s|%-17s|' '---' '---' '---' '---' '---')"

resolve_service() {
    local type="$1"
    local name="$2"
    local resolve_out=$(dns-sd -L "$name" "$type" local 2>/dev/null | awk '/Add/ {print $6 " " $7; exit 0}')
    local host=$(echo "$resolve_out" | awk '{print $1}')
    local port=$(echo "$resolve_out" | awk '{print $2}')
    local audio="No"
    [[ "$type" =~ _airplay|_raop|_googlecast|_spotify ]] && audio="YES"
    
    if [[ -n "$host" ]]; then
        printf "| %-20s | %-25s | %-30s | %-15s | %-15s |\n" "$type" "$name" "$host" "$port" "$audio" >> "$REPORT_FILE"
    fi
}
export -f resolve_service
export REPORT_FILE

SERVICE_TYPES=("_airplay._tcp." "_raop._tcp." "_googlecast._tcp." "_spotify-connect._tcp." "_http._tcp." "_printer._tcp." "_ipp._tcp." "_ssh._tcp." "_smb._tcp.")

for service in "${SERVICE_TYPES[@]}"; do
    timeout "$BROWSE_TIME" dns-sd -B "$service" local 2>/dev/null | \
    grep 'Add' | \
    awk -v script="$0" '{
        TYPE=$4; NAME=$5; gsub(/"/, "", NAME);
        system(script " internal_resolve \"" TYPE "\" \"" NAME "\"")
    }'
done

if [ "$1" == "internal_resolve" ]; then
    resolve_service "$2" "$3"
    exit 0
fi

log ""

# --- Phase 4: Randomized Port Scan ---
console "Step 5/5: Deep Scanning Targets (This will take time)..."
log "--- Phase 4: Deep Port Scan (Obscure + Standard) ---"
log "Coverage: System Ports (1-1024) + Critical + 10% Random High Ports"
log "$(printf '| %-18s | %-25s | %-6s | %-35s | %-15s |' 'Hop/Location' 'IP Address' 'Port' 'Service Version' 'Suspicion Level')"
log "$(printf '|%-20s|%-27s|%-8s|%-37s|%-17s|' '---' '---' '---' '---' '---')"

# Scan using the generated PORT list ($SCAN_PORTS)
# -sV: Version detection
# -Pn: Treat hosts as online
# --open: Only show open ports
sudo nmap -p "$SCAN_PORTS" -sV -Pn -n --open $TIMING $TARGET_STRING 2>/dev/null | \
awk -v gateway_ip="$GATEWAY_IP" -v report_file="$REPORT_FILE" '
    BEGIN { FS="[ \t]*" }
    
    /Nmap scan report for/ { 
        IP = $5;
        if (IP == "") IP = $NF; 
        
        if (IP == gateway_ip) HOP="Hop 1 (Gateway)";
        else if (match(IP, /192\.168\.|10\./)) HOP="Hop 0 (Local)";
        else HOP="Remote Hop";
    }

    /^[0-9]+\// { 
        PORT_PROTO = $1;
        SERVICE = $3;
        VERSION = "";
        for (i = 4; i <= NF; i++) VERSION = VERSION " " $i;
        
        split(PORT_PROTO, pp, "/");
        PORT = pp[1];

        SUSPICION="-";
        if (PORT ~ /11434|5000|8080|8000/) {
            if (VERSION ~ /Ollama|Torch|Python|Gunicorn|Werkzeug|Uvicorn/) SUSPICION="*** LLM/AI ***";
            else SUSPICION="Web/App";
        }
        else if (PORT ~ /554|3689|5060|1935/) SUSPICION="*** AUDIO/CAM ***";
        else if (PORT ~ /22|23|3389/) SUSPICION="Remote Admin";
        
        # Only log if output is valid
        if (IP != "") {
             printf "| %-18s | %-25s | %-6s | %-35s | %-15s |\n", HOP, IP, PORT, substr(VERSION, 1, 33), SUSPICION >> report_file;
        }
    }
'

console "-----------------------------------------------------------------"
console "✅ Discovery Complete."
console "📄 Report saved to: $PWD/$REPORT_FILE"

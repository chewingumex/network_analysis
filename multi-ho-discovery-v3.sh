#!/bin/bash

# --- Configuration ---
TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
REPORT_FILE="scan_report_${TIMESTAMP}.txt"
BROWSE_TIME=4                # Increased slightly for better mDNS catch
DESTINATION="8.8.8.8"        # Destination for traceroute
MAX_HOPS=4                   # Max hops to scan

# Nmap Timing Template: 
# -T4 is fast. If this crashes your network or is too aggressive, change to -T3.
TIMING="-T4" 

# --- Privacy & Setup ---
# We redirect all detailed output to the file.
# Console will only show status updates.

echo "--- Initialization ---"
if ! command -v nmap &> /dev/null; then
    echo "Error: 'nmap' is not installed. Please install it."
    exit 1
fi

touch "$REPORT_FILE"
chmod 600 "$REPORT_FILE" # Restrict read permissions to the owner for privacy

log() {
    echo "$1" >> "$REPORT_FILE"
}

console() {
    echo "$1"
}

console "🔒 Privacy Mode: Active. Detailed IP data saved to $REPORT_FILE only."
console "🔎 Starting Autonomous Multi-Hop Discovery (Top 13,000 Ports)..."
console "-----------------------------------------------------------------"

# Write Header to Log
log "=================================================================================="
log " Multi-Hop Network Discovery Report"
log " Generated: $(date)"
log " Scope: Local Subnet + Up to $MAX_HOPS Remote Hops"
log " Port Coverage: Top 20% (approx 13,000 ports)"
log "=================================================================================="
log ""

# --- Phase 1: Native macOS Network Discovery ---
console "Step 1/4: Mapping Local Network Topology..."

GATEWAY_IP=$(route -n get default | awk '/gateway:/ {print $2}')
INTERFACE=$(route -n get default | awk '/interface:/ {print $2}')
LOCAL_IP=$(ipconfig getifaddr "$INTERFACE")

if [ -z "$GATEWAY_IP" ] || [ -z "$LOCAL_IP" ]; then
    console "Error: Network mapping failed. Check connection."
    exit 1
fi

# Calculate Subnet (Approximation for speed: /24)
LOCAL_SUBNET=$(echo "$LOCAL_IP" | cut -d'.' -f1-3).0/24

log "--- Network Topology ---"
log "Gateway IP: $GATEWAY_IP"
log "Local Interface: $INTERFACE"
log "Target Subnet: $LOCAL_SUBNET"
log "------------------------"

# --- Phase 2: Trace Remote Hops ---
console "Step 2/4: Tracing Remote Hops (Limit: $MAX_HOPS)..."

TARGETS=("$LOCAL_SUBNET")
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
log "Full Scan Target List: $TARGET_STRING"
log ""

# --- Phase 3: mDNS Discovery (Local Audio/Cloud Links) ---
console "Step 3/4: Scanning mDNS (Bonjour) Services..."
log "--- Phase 3: mDNS Service Discovery (Local Layer) ---"
log "$(printf '| %-20s | %-25s | %-30s | %-15s | %-15s |' 'Service Type' 'Instance Name' 'Host/IP' 'Port' 'Audio/Cloud')"
log "$(printf '|%-22s|%-27s|%-32s|%-17s|%-17s|' '----------------------' '---------------------------' '--------------------------------' '-----------------' '-----------------')"

# Helper function for mDNS resolution (internal use only)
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

# Export function for subshell usage
export -f resolve_service
export REPORT_FILE

SERVICE_TYPES=("_airplay._tcp." "_raop._tcp." "_googlecast._tcp." "_spotify-connect._tcp." "_http._tcp." "_printer._tcp." "_ipp._tcp.")

for service in "${SERVICE_TYPES[@]}"; do
    # We capture output to avoid stdout leak, process internally
    timeout "$BROWSE_TIME" dns-sd -B "$service" local 2>/dev/null | \
    grep 'Add' | \
    awk -v script="$0" '{
        TYPE=$4; NAME=$5; gsub(/"/, "", NAME);
        # Call the script recursively to handle the logic cleanly
        system(script " internal_resolve \"" TYPE "\" \"" NAME "\"")
    }'
done

# Internal hook for the recursion above
if [ "$1" == "internal_resolve" ]; then
    resolve_service "$2" "$3"
    exit 0
fi

log ""

# --- Phase 4: Massive Nmap Scan ---
console "Step 4/4: Performing Deep Scan (Top 13,000 Ports) on ${#TARGETS[@]} targets..."
console "      (This may take several minutes. Please wait.)"

log "--- Phase 4: Deep Port Scan (Top 20% / ~13,000 Ports) ---"
log "Flags: -sV (Version Detect) -Pn (No Ping) $TIMING (Timing)"
log "$(printf '| %-18s | %-25s | %-6s | %-35s | %-15s |' 'Hop/Location' 'IP Address' 'Port' 'Service Version' 'Suspicion Level')"
log "$(printf '|%-20s|%-27s|%-8s|%-37s|%-17s|' '--------------------' '---------------------------' '--------' '-------------------------------------' '-----------------')"

# Nmap Execution
# --top-ports 13000: Scans the top 13k most common ports (approx 20% of 65k)
sudo nmap --top-ports 13000 -sV -Pn -n --open $TIMING $TARGET_STRING 2>/dev/null | \
awk -v gateway_ip="$GATEWAY_IP" -v local_subnet="$LOCAL_SUBNET" -v report_file="$REPORT_FILE" '
    BEGIN { FS="[ \t]*" }
    
    /Nmap scan report for/ { 
        IP = $5;
        if (IP == "") IP = $NF; 
        
        # Labeling Hops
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

        # Suspicion Logic
        SUSPICION="-";
        
        # LLM Ports
        if (PORT ~ /11434|5000|8080|8000/) {
            if (VERSION ~ /Ollama|Torch|Python|Gunicorn|Werkzeug|Uvicorn/) SUSPICION="*** LLM/AI ***";
            else SUSPICION="Web/App (Check)";
        }
        # Audio / Surveillance Ports
        else if (PORT ~ /554|3689|5060|1935/) SUSPICION="*** AUDIO/CAM ***";
        # Remote Access
        else if (PORT ~ /22|23|3389/) SUSPICION="Remote Admin";
        
        # Formatted Output Line
        printf "| %-18s | %-25s | %-6s | %-35s | %-15s |\n", HOP, IP, PORT, substr(VERSION, 1, 33), SUSPICION >> report_file;
    }
'

# --- Finalization ---
console "-----------------------------------------------------------------"
console "✅ Discovery Complete."
console "📄 Detailed report saved to: $PWD/$REPORT_FILE"
console "🔒 Localhost data was masked in console output."

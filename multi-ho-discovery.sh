#!/bin/bash

# --- Configuration ---
BROWSE_TIME=3               # Time for mDNS scan
DESTINATION="8.8.8.8"       # Destination for traceroute to find hops
MAX_HOPS=4                  # How many hops outward to scan

# Ports for: Standard Services, Audio/Video (RTSP, SIP, AirPlay), and LLMs (Ollama, LocalAI, Flask)
PORTS_TO_SCAN="21,22,23,80,443,631,3389,554,3689,5000,5001,5060,8000,8080,11434"

# --- Tool Check ---
if ! command -v nmap &> /dev/null; then
    echo "Error: The 'nmap' command is not available. Please install it (brew install nmap)."
    exit 1
fi

echo "🔎 Autonomous Multi-Hop AI & Audio Service Discovery (macOS Native)"
echo "---------------------------------------------------------------------------------"

# --- Step 1: Native macOS Network Discovery ---
echo "--- Phase 1: Determining Network Topology (Native macOS) ---"

# 1. Find Default Gateway using macOS 'route' command
GATEWAY_IP=$(route -n get default | awk '/gateway:/ {print $2}')

if [ -z "$GATEWAY_IP" ]; then
    echo "Error: Could not determine default gateway. Are you connected to a network?"
    exit 1
fi
echo "✅ Local Gateway (Hop 1): $GATEWAY_IP"

# 2. Find Local Interface and IP
INTERFACE=$(route -n get default | awk '/interface:/ {print $2}')
LOCAL_IP=$(ipconfig getifaddr "$INTERFACE")

if [ -z "$LOCAL_IP" ]; then
    echo "Error: Could not determine local IP address."
    exit 1
fi
echo "✅ Local IP: $LOCAL_IP ($INTERFACE)"

# 3. Determine Local Subnet (CIDR)
# Calculating CIDR on bash without 'ip' is tricky, so we will use Nmap to scan the local range roughly
# or simply assume standard /24 for the local scan if mask logic is complex. 
# We will use a safe approximation: The first 3 octets of local IP + .0/24
LOCAL_SUBNET=$(echo "$LOCAL_IP" | cut -d'.' -f1-3).0/24
echo "✅ Local Subnet Target: $LOCAL_SUBNET"

# --- Step 2: Multi-Hop Discovery (Traceroute) ---
echo -e "\n--- Phase 2: Mapping Remote Hops (Up to $MAX_HOPS) ---"
echo "Tracing route to $DESTINATION to find neighboring infrastructure..."

# We use an array to store targets. Start with Local Subnet.
TARGETS=("$LOCAL_SUBNET")

# Run traceroute, limit max TTL to MAX_HOPS, extract IPs
HOP_IPS=$(traceroute -n -m "$MAX_HOPS" -w 1 "$DESTINATION" 2>/dev/null | awk '{print $2}' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' | grep -v "$LOCAL_IP")

i=1
for hop in $HOP_IPS; do
    # Skip if it's the gateway (already covered by subnet scan) or local ip
    if [[ "$hop" != "$GATEWAY_IP" && "$hop" != "$LOCAL_IP" ]]; then
        echo "   Found Hop $i: $hop"
        TARGETS+=("$hop")
    fi
    ((i++))
done

# Join targets with spaces for Nmap
TARGET_STRING="${TARGETS[*]}"

# --- Helper Function: Resolve mDNS (unchanged logic) ---
resolve_local_service() {
    local type="$1"
    local name="$2"

    # Use dns-sd to resolve
    local resolve_output=$(dns-sd -L "$name" "$type" local 2>/dev/null | awk '/Add/ {print $6 " " $7; exit 0}')
    local resolved_host=""
    local resolved_port=""
    
    if [[ -n "$resolve_output" ]]; then
        resolved_host=$(echo "$resolve_output" | awk '{print $1}')
        resolved_port=$(echo "$resolve_output" | awk '{print $2}')
    fi

    # Simplified TXT record fetch
    local txt_data="N/A" # Skipping complex TXT parse for stability in this snippet, can re-add if needed

    # Audio Capability Check
    local audio_cap="No"
    if [[ "$type" =~ _airplay|_raop|_dlna|_spotify|_youtube ]]; then
        audio_cap="Yes (Type)"
    fi
    
    local ip_to_block=$(dig +short "$resolved_host" | head -n 1)
    
    # Print formatted row
    printf "| %-21s | %-24s | %-33s | %-20s | %-6s | %-14s | sudo pfctl -t blocked_hosts -T add %s |\n" \
           "0 (Local mDNS)" "$type" "$name" "$resolved_host" "$resolved_port" "$audio_cap" "$ip_to_block"
}

# Allow script to call itself for mDNS loop
if [ "$1" == "resolve_local_service" ]; then
    resolve_local_service "$2" "$3"
    exit 0
fi

# --- Phase 3: mDNS Scan ---
echo -e "\n--- Phase 3: Scanning Local mDNS (Audio/Cloud Links) ---"
echo "------------------------------------------------------------------------------------------------------------------------------------------------"
printf "| %-21s | %-24s | %-33s | %-20s | %-6s | %-14s | %-40s |\n" "Hop" "Service/Type" "Name" "Host/IP" "Port" "Audio/LLM" "Block Action (Mac)"
echo "------------------------------------------------------------------------------------------------------------------------------------------------"

SERVICE_TYPES=("_airplay._tcp." "_raop._tcp." "_googlecast._tcp." "_spotify-connect._tcp." "_http._tcp.")

for service in "${SERVICE_TYPES[@]}"; do
    timeout "$BROWSE_TIME" dns-sd -B "$service" local 2>/dev/null | \
    grep 'Add' | \
    awk '{
        TYPE=$4; NAME=$5; gsub(/"/, "", NAME);
        system("./multi-hop-discovery-v2.sh resolve_local_service " TYPE " " NAME);
    }' | grep -v 'localhost'
done

# --- Phase 4: Nmap Unicast Scan (Local + Remote Hops) ---
echo -e "\n--- Phase 4: Active Nmap Scan on Targets: ${TARGETS[*]} ---"
echo "Scanning for LLM ports (11434, 5000), Audio (554, 5060), and Cloud Proxies..."

# Nmap Command
# -sV: Version detection (crucial for finding "Ollama" or "Flask")
# -Pn: Treat hosts as online (needed for some firewalled hops)
# -n: No DNS resolution (faster)
# --open: Only show open ports
sudo nmap -p "$PORTS_TO_SCAN" -sV -Pn -n --open $TARGET_STRING 2>/dev/null | \
awk -v gateway_ip="$GATEWAY_IP" '
    BEGIN { FS="[ \t]*" }
    
    /Nmap scan report for/ { 
        IP = $5;
        if (IP == "") IP = $NF; # Handle variations in nmap output
        
        # Determine Hop Label
        if (IP == gateway_ip) HOP_LABEL="Hop 1 (Gateway)";
        else if (match(IP, /192\.168\.|10\.|172\.(1[6-9]|2[0-9]|3[0-1])\./)) HOP_LABEL="Hop 0 (Local)";
        else HOP_LABEL="Hop 2-4 (Remote)";
    }

    /^[0-9]+\// { 
        PORT_PROTOCOL = $1;
        SERVICE = $3;
        VERSION = "";
        for (i = 4; i <= NF; i++) VERSION = VERSION " " $i;
        
        split(PORT_PROTOCOL, pp, "/");
        PORT = pp[1];
        PROTO = pp[2];

        # Heuristics for LLM / Audio
        CAPABILITY="No";
        if (PORT ~ /11434/) CAPABILITY="**YES (LLM)**";
        else if (PORT ~ /554|3689|5060/) CAPABILITY="Yes (Audio/VoIP)";
        else if (VERSION ~ /Ollama|Torch|Python|Gunicorn/) CAPABILITY="**YES (AI/ML)**";
        
        printf "| %-21s | %-24s | %-33s | %-20s | %-6s | %-14s | sudo pfctl -t blocked_hosts -T add %s |\n", \
               HOP_LABEL, SERVICE, substr(VERSION, 1, 30), IP, PORT, CAPABILITY, IP;
    }
'

echo "------------------------------------------------------------------------------------------------------------------------------------------------"
echo "✅ Scan Complete."

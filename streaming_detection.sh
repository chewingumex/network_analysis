#!/bin/bash
#
# Local Network Surveillance and Audio Device Explorer
# Fixed for macOS (Darwin) AWK compatibility
#

# --- CONFIGURATION ---
REPORT_FILE="network_profiling_report_$(date +%Y%m%d_%H%M%S).md"
# Ports to flag as suspicious (Streaming, VoIP, Management)
SUSPICIOUS_PORTS="80,443,554,5060,8000,8080"
# Global variable to store the detected active interface
ACTIVE_INTERFACE=""

# --- UTILITY FUNCTIONS ---

check_prerequisites() {
    if ! command -v nmap &> /dev/null; then
        echo "Error: nmap is required but not installed."
        echo "Please install nmap (e.g., 'brew install nmap')."
        exit 1
    fi
}

get_local_subnet() {
    # 1. Determine the primary active interface
    local interface=$(route -n get default 2>/dev/null | awk '/interface:/ {print $2}')

    if [ -z "$interface" ]; then
        echo "Error: Could not determine active network interface via 'route' command." >&2
        return 1
    fi
    
    ACTIVE_INTERFACE="$interface"
    echo "Active Interface Detected: $interface" >&2
    
    # 2. Get the IP address
    local ip_line
    ip_line=$(ifconfig "$interface" 2>/dev/null | awk '/inet / {print $2}' | head -n 1)
    
    if [ -z "$ip_line" ]; then
        echo "Error: Could not get IP Address for interface $interface." >&2
        return 1
    fi

    # 3. Calculate Subnet CIDR (Assuming /24 for local scans)
    local network_prefix=$(echo "$ip_line" | awk -F'.' '{print $1"."$2"."$3}')
    local subnet_cidr="${network_prefix}.0/24"
    
    echo "$subnet_cidr"
}

# --- CORE FUNCTIONALITY ---

run_scan() {
    local target_subnet="$1"
    local scan_output_file="nmap_raw_$(date +%H%M%S).txt"

    echo "========================================================="
    echo "--- 1. STARTING NETWORK SCAN ---"
    echo "========================================================="
    echo "Scanning local subnet: $target_subnet"
    echo "Running detailed nmap scan (requires sudo password)..."
    
    # Run nmap: -T4 (fast), -sV (versions), -O (OS detect), -Pn (no ping), -p (specific ports)
    sudo nmap -T4 -sV -O -Pn -p "$SUSPICIOUS_PORTS" "$target_subnet" -oN "$scan_output_file"

    if [ $? -ne 0 ]; then
        echo "Error: nmap scan failed. Check $scan_output_file."
        exit 1
    fi
    
    echo "Scan complete. Analyzing results..."
    analyze_scan_results "$scan_output_file"
}

analyze_scan_results() {
    local nmap_file="$1"
    local parser_file="scan_parser.awk"

    echo "### Device Profiling Report: $(date)" > "$REPORT_FILE"
    echo "**Target Subnet:** $TARGET_SUBNET" >> "$REPORT_FILE"
    
    local host_ip="Unknown"
    if [ -n "$ACTIVE_INTERFACE" ]; then
        host_ip=$(ifconfig "$ACTIVE_INTERFACE" 2>/dev/null | awk '/inet / {print $2}' | head -n 1)
    fi
    
    echo "**Scanning Host IP:** $host_ip" >> "$REPORT_FILE"
    echo "---" >> "$REPORT_FILE"

    local active_hosts=$(grep "Nmap scan report for" "$nmap_file" | wc -l)
    echo "#### Active Hosts Found: $active_hosts" >> "$REPORT_FILE"
    echo "" >> "$REPORT_FILE"

    # --- CREATE TEMP AWK SCRIPT ---
    # We write this to a file to avoid syntax errors with BSD awk
    cat << 'EOF' > "$parser_file"
    # Define function GLOBALLY, not inside BEGIN
    function print_device() {
        # Only print if we found suspicious ports
        if (current_ports != "") {
            host_counter++;
            
            print "---";
            print "### Agent #" host_counter ": " current_ip;
            print "A potentially interesting host was found based on open communication/streaming ports.";
            print "**Suspected Role:** Streaming/VoIP Device, Camera, or IOT Agent";
            print "**IP Address:** `" current_ip "`";
            print "**MAC Address:** `" current_mac "`";
            
            if (current_os != "") {
                sub(/OS details: /, "", current_os);
                print "**OS/Fingerprint:** " current_os;
            } else {
                print "**OS/Fingerprint:** Unknown (No response to OS probe)";
            }
            
            print "**Open Ports (Suspicious):**";
            print "```";
            print current_ports;
            print "```";
        }
        # Reset variables
        current_ip = ""; 
        current_mac = ""; 
        current_ports = ""; 
        current_os = "";
    }

    BEGIN { 
        FS="[ \t]*"; 
        OFS="\n"; 
        host_counter = 0;
    }
    
    /Nmap scan report for/ { 
        if (current_ip != "") { print_device(); }
        
        # IP is usually $5 (host (ip)), but sometimes $4 just (ip)
        if ($5 != "") {
             current_ip = $5;
             # remove parenthesis if present
             gsub(/[()]/, "", current_ip);
        } else {
             current_ip = $4;
        }
    }

    /MAC Address:/ { 
        # Capture the whole line, then clean it up later or just take fields
        current_mac = $0;
        sub(/MAC Address: /, "", current_mac);
    }

    # Match open ports
    /tcp.*open/ {
        current_ports = current_ports $0 "\n";
    }

    # Match OS details
    /OS details:/ {
        current_os = $0;
    }

    END {
        if (current_ip != "") { print_device(); }
        print "---";
        print "## Analysis Complete";
        print "Total suspicious agents flagged: " host_counter;
    }
EOF

    # Execute the AWK script
    awk -f "$parser_file" "$nmap_file" >> "$REPORT_FILE"

    # Cleanup
    rm -f "$nmap_file" "$parser_file"
    
    echo "========================================================="
    echo "Analysis complete. Report saved to: $REPORT_FILE"
    echo "========================================================="
}

# --- MAIN EXECUTION ---

check_prerequisites
TARGET_SUBNET=$(get_local_subnet 2>/dev/null)

if [ -z "$TARGET_SUBNET" ]; then
    echo "Fatal Error: Could not determine the subnet to scan."
    exit 1
fi

run_scan "$TARGET_SUBNET"

echo ""
echo "Next Steps:"
echo "1. Review the generated '$REPORT_FILE'."

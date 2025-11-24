#!/bin/bash
#
# Local Network Surveillance and Audio Device Explorer
#
# This script uses nmap to scan the local subnet, identify active hosts, 
# and profile them for common ports associated with IoT, VoIP, and streaming 
# devices (e.g., security cameras, microphones, smart speakers).
#
# Optimized for Darwin (macOS) systems.
#
# Usage:
#   1. Make the script executable: chmod +x network_explorer.sh
#   2. Run without sudo: ./network_explorer.sh
#
# NOTE: The script will prompt for your sudo password when executing the
# necessary 'nmap' and 'ifconfig' commands for deep network discovery.
#
# Prerequisites: nmap, ifconfig/route (standard network tools).
#
# --- CONFIGURATION ---
REPORT_FILE="network_profiling_report_$(date +%Y%m%d_%H%M%S).md"
# Ports to flag as suspicious (Streaming, VoIP, Management)
SUSPICIOUS_PORTS="80,443,554,5060,8000,8080"
# Global variable to store the detected active interface
ACTIVE_INTERFACE=""

# --- UTILITY FUNCTIONS ---

# Check for required tools
check_prerequisites() {
    if ! command -v nmap &> /dev/null; then
        echo "Error: nmap is required but not installed."
        echo "Please install nmap (e.g., 'brew install nmap')."
        exit 1
    fi
}

# Determine the local network interface and subnet (optimized for Darwin)
get_local_subnet() {
    # 1. Determine the primary active interface (e.g., en0, en1, Wi-Fi)
    # Use 'route' to find the interface associated with the default gateway.
    # The output of this command is usually reliable across modern macOS versions.
    local interface=$(route -n get default 2>/dev/null | awk '/interface:/ {print $2}')

    if [ -z "$interface" ]; then
        echo "Error: Could not determine active network interface via 'route' command." >&2
        return 1
    fi
    
    # Store the detected interface globally for other functions
    ACTIVE_INTERFACE="$interface"
    
    echo "Active Interface Detected: $interface" >&2
    
    # 2. Get the IP address for the detected interface (requires sudo for full reliability on some setups)
    # Use sudo ifconfig to reliably get the IP address and netmask.
    local ip_line
    # Use the appropriate command for macOS/BSD:
    ip_line=$(sudo ifconfig "$interface" 2>/dev/null | awk '/inet / {print $2}' | head -n 1)
    
    local ip_addr="$ip_line"

    if [ -z "$ip_addr" ]; then
        echo "Error: Could not get IP Address for interface $interface." >&2
        return 1
    fi

    # 3. Calculate Subnet CIDR
    # On macOS, the simplest reliable way for a local scan is to assume a /24 (255.255.255.0) mask.
    local network_prefix=$(echo "$ip_addr" | awk -F'.' '{print $1"."$2"."$3}')
    local subnet_cidr="${network_prefix}.0/24"
    
    echo "$subnet_cidr"
}

# --- CORE FUNCTIONALITY ---

# Scan the network for active hosts and suspicious ports
run_scan() {
    local target_subnet="$1"
    local scan_output_file="nmap_raw_$(date +%H%M%S).txt"

    echo "========================================================="
    echo "--- 1. STARTING NETWORK SCAN ---"
    echo "========================================================="
    echo "Scanning local subnet: $target_subnet"
    echo "Running detailed nmap scan (requires sudo password)..."
    echo "This may take a few minutes..."
    echo ""

    # Run nmap with selected options, including OS detection and port scanning.
    # REQUIRES SUDO
    sudo nmap -T4 -sV -O -Pn -p "$SUSPICIOUS_PORTS" "$target_subnet" -oN "$scan_output_file"

    if [ $? -ne 0 ]; then
        echo "Error: nmap scan failed. Check the output in $scan_output_file. (nmap exit code $?)"
        exit 1
    fi
    
    echo "Scan complete. Analyzing results..."
    analyze_scan_results "$scan_output_file"
}

# Analyze the nmap results and generate a Markdown report
analyze_scan_results() {
    local nmap_file="$1"

    echo "### Device Profiling Report: $(date)" > "$REPORT_FILE"
    echo "**Target Subnet:** $TARGET_SUBNET" >> "$REPORT_FILE"
    
    # Get the host IP using the globally detected interface (ACTIVE_INTERFACE)
    local host_ip="Unknown (Interface not set)"
    if [ -n "$ACTIVE_INTERFACE" ]; then
        # Use sudo ifconfig to reliably get the IP address
        host_ip=$(sudo ifconfig "$ACTIVE_INTERFACE" 2>/dev/null | awk '/inet / {print $2}' | head -n 1)
    fi
    
    echo "**Scanning Host IP:** ${host_ip:-Unknown (ifconfig error)}" >> "$REPORT_FILE"
    echo "---" >> "$REPORT_FILE"

    local active_hosts=$(grep "Nmap scan report for" "$nmap_file" | wc -l)
    echo "#### Active Hosts Found: $active_hosts" >> "$REPORT_FILE"
    echo "" >> "$REPORT_FILE"

    # Use awk to iterate over host blocks and extract key information
    # We look for hosts that have at least one of the suspicious ports open
    
    # Initialize variables for AWK processing
    local current_ip=""
    local current_mac=""
    local current_ports=""
    local current_os=""
    local host_counter=0
    
    # The AWK script processes the nmap normal output file line by line
    local awk_script=$(cat << 'AWK_SCRIPT_EOF'
    BEGIN { 
        FS="[ \t]*"; 
        OFS="\n"; 
        
        # --- Function to print a flagged device report ---
        
        print_device = function() {
            # Only print if we found suspicious ports
            if (current_ports != "") {
                host_counter++;
                
                print "---";
                print "### Agent #" host_counter ": " current_ip;
                print "A potentially interesting host was found based on open communication/streaming ports.";
                print "**Suspected Role:** Streaming/VoIP Device, Camera, or IOT Agent";
                print "**IP Address:** `" current_ip "`";
                print "**MAC Address:** `" current_mac "`";
                
                # Clean up and print OS/Ports
                if (current_os != "") {
                    sub(/OS details: /, "", current_os);
                    print "**OS/Fingerprint:** " current_os;
                } else {
                    print "**OS/Fingerprint:** Unknown (No response to OS probe)";
                }
                
                print "**Open Ports (Suspicious):**";
                print "\`\`\`"
                print current_ports;
                print "\`\`\`"
            }
            # Reset variables for next host
            current_ip = ""; 
            current_mac = ""; 
            current_ports = ""; 
            current_os = "";
        };
    }
    
    /Nmap scan report for/ { 
        # New host detected, if we have previous data, process it first
        if (current_ip != "") { print_device(); }
        current_ip = $5; # IP is usually the 5th field
        if ($4 != current_ip) { current_ip = $4; } # Handle cases where hostname is missing
    }

    /MAC Address:/ { 
        current_mac = $3 " (" substr($0, index($0, "(")+1, length($0) - index($0, "(") - 1) ")";
    }

    # Match lines for open ports (554, 5060, etc.)
    /tcp.*open.*(rtsp|sip|http-alt|http)/ {
        current_ports = current_ports $0 "\n";
    }

    # Match line for OS details
    /OS details:/ {
        current_os = $0;
    }

    # END block runs after the last line of the file
    END {
        if (current_ip != "") { print_device(); }
        print "---";
        print "## Analysis Complete";
        print "Total suspicious agents flagged: " host_counter;
    }
AWK_SCRIPT_EOF
    )

    # Execute the AWK script, writing output to the report file
    echo "$awk_script" | awk -f - "$nmap_file" >> "$REPORT_FILE"

    echo "========================================================="
    echo "Analysis complete. Report saved to: $REPORT_FILE"
    echo "========================================================="
    
    # Clean up the raw nmap output file
    rm -f "$nmap_file"
}

# --- MAIN EXECUTION ---

check_prerequisites
# Get the subnet; all output from this function (including errors) is redirected to stderr or discarded,
# ensuring only the final CIDR makes it into the variable.
TARGET_SUBNET=$(get_local_subnet 2>/dev/null)

if [ -z "$TARGET_SUBNET" ]; then
    # The error message should have already been printed by get_local_subnet 
    # to stderr, but we exit cleanly here.
    echo "Fatal Error: Could not determine the subnet to scan. Check the output above."
    exit 1
fi

run_scan "$TARGET_SUBNET"

echo ""
echo "Next Steps:"
echo "1. Review the generated '$REPORT_FILE' for suspicious agents."
echo "2. If an agent is flagged, look for its IP in the logs generated by 'network_monitor.sh'."
echo "3. Traffic spikes between a flagged agent and a central server (e.g., high UDP/RTP traffic to an external IP) could correspond to active streaming/audio transmission."
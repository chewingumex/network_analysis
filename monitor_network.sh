#!/bin/bash
#
# Network Traffic Monitor and Decoder
#
# This script uses tshark (Wireshark's command-line utility) to capture 
# network traffic on specific interfaces and provides a function to decode the 
# raw .pcap file into a human-readable log format. It now includes a function
# to analyze the decoded log and produce a summary report.
#
# Prerequisites: tshark (installed with Wireshark) and necessary permissions (sudo/root).
#
# Usage:
# 1. To capture on the active interface: sudo ./monitor_network.sh
# 2. To capture on every interface: sudo ./monitor_network.sh all
# 3. To decode the latest captured file: ./monitor_network.sh decode
# 4. To analyze the latest decoded log: ./monitor_network.sh analyze
#
# NOTE: By default only the interface carrying the default route is captured.
# With 'all' (or if there is no default route), interfaces are discovered using
# 'ifconfig'. Either way they are validated against the list from tshark -D.

# --- CONFIGURATION ---
# Define the output file for the raw packet capture.
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
OUTPUT_PCAP="capture_${TIMESTAMP}.pcap"

# DYNAMIC INTERFACE DISCOVERY:
# 1. Run ifconfig (suppress errors).
# 2. Grep for lines starting with an interface name (e.g., "en0:").
# 3. Cut the line to get only the name (e.g., "en0").
# 4. Translate newlines to commas (for shell array reading).
# 5. Remove the trailing comma.
DYNAMIC_INTERFACES=$(ifconfig 2>/dev/null | grep -E '^[a-zA-Z0-9]+:' | cut -d ':' -f 1 | tr '\n' ',' | sed 's/,$//')

# The interface carrying the default route (e.g. "en0", or "utunX" on a full-tunnel VPN).
ACTIVE_INTERFACE=$(route -n get default 2>/dev/null | awk '/interface:/ {print $2}')

if [ "$1" == "all" ]; then
    CAPTURE_INTERFACES="${DYNAMIC_INTERFACES}"
else
    # Fall back to all interfaces when there is no default route.
    CAPTURE_INTERFACES="${ACTIVE_INTERFACE:-$DYNAMIC_INTERFACES}"
fi

# --- UTILITY FUNCTIONS ---

# Check if tshark is installed
check_tshark() {
    if ! command -v tshark &> /dev/null
    then
        echo "Error: tshark (Wireshark CLI) could not be found."
        echo "Please install Wireshark or tshark using your distribution's package manager."
        exit 1
    fi
}

# --- CORE FUNCTIONALITY ---

# Function to capture network traffic on the defined interfaces
start_capture() {
    echo "==================================================================="
    echo "--- 1. STARTING NETWORK CAPTURE (Requires sudo/root) ---"
    echo "==================================================================="
    echo "Requested interfaces: $CAPTURE_INTERFACES"
    echo "Raw packet data will be saved to: $OUTPUT_PCAP"
    echo "Press Ctrl+C to stop the capture."
    echo ""

    # --------------------------------------------------------------------------
    # FIX: Validate requested interfaces against tshark's known devices (-D).
    # This prevents the "No such device" error by filtering out unavailable interfaces.
    # --------------------------------------------------------------------------
    local AVAILABLE_INTERFACES=""
    # Get the list of sniffable devices from tshark (outputting only the names)
    local PCAP_DEVICES=$(tshark -D 2>/dev/null | awk '{print $2}' | sed 's/\.$//')
    
    local INTERFACE_ARGS=()
    # The existing logic correctly reads the comma-separated string from the 
    # dynamically populated CAPTURE_INTERFACES variable.
    IFS=',' read -ra REQUESTED_DEVICES <<< "$CAPTURE_INTERFACES"
    
    local found_count=0
    local failed_list=""

    for i_name in "${REQUESTED_DEVICES[@]}"; do
        # Check if the requested interface name exists in the list of PCAP devices
        if echo "$PCAP_DEVICES" | grep -q "^$i_name$"; then
            # Interface is detected by tshark/libpcap
            INTERFACE_ARGS+=( "-i" "$i_name" )
            AVAILABLE_INTERFACES+="$i_name,"
            found_count=$((found_count + 1))
        else
            # Interface is NOT detected by tshark/libpcap
            failed_list+="$i_name "
        fi
    done
    
    # Trim trailing comma
    AVAILABLE_INTERFACES=${AVAILABLE_INTERFACES%,}

    if [ "$found_count" -eq 0 ]; then
        echo "Error: No available interfaces found from the list ($CAPTURE_INTERFACES)."
        echo "Please check your tshark installation or permissions."
        return 1
    fi

    if [ -n "$failed_list" ]; then
        echo "Warning: Skipped unavailable interface(s): $failed_list"
        echo "These interfaces may be internal kernel interfaces, virtual/VPN components, or protected by the OS."
    fi
    
    echo "Capturing on validated interfaces: $AVAILABLE_INTERFACES"
    
    # The tshark command now uses the dynamically created INTERFACE_ARGS array.
    tshark "${INTERFACE_ARGS[@]}" -w "$OUTPUT_PCAP"
    
    # tshark will exit when Ctrl+C is pressed, returning control here.
    echo ""
    echo "Capture stopped. Raw data saved to $OUTPUT_PCAP."
}

# Function to decode the captured PCAP file into a structured, human-readable format
decode_capture() {
    local input_pcap="$1"
    # Derive the output log filename from the input PCAP file for better linking
    local decoded_output_log="${input_pcap%.pcap}_decoded.log"

    if [ ! -f "$input_pcap" ]; then
        echo "Error: Capture file '$input_pcap' not found."
        echo "If running 'decode' without specifying a file, ensure there's a recent .pcap in this directory."
        return 1
    fi

    echo "==================================================================="
    echo "--- 2. DECODING TRAFFIC ---"
    echo "==================================================================="
    echo "Input file: $input_pcap"
    echo "Output log: $decoded_output_log"
    echo "This may take a moment depending on the file size..."
    
    # Define a clean header for the decoded output
    HEADER=$(printf "%-8s | %-20s | %-15s | %-15s | %-10s | %-7s | %s\n" "No." "Time (Epoch)" "Source IP" "Dest IP" "Protocol" "Length" "Info Summary")
    SEPARATOR=$(printf "%s" "---------------------------------------------------------------------------------------------------------------------------------")
    
    # Write the header and separator to the output file
    echo "$SEPARATOR" > "$decoded_output_log"
    echo "$HEADER" >> "$decoded_output_log"
    echo "$SEPARATOR" >> "$decoded_output_log"

    # tshark command for decoding:
    tshark -r "$input_pcap" -T fields -E separator=',' \
        -e frame.number \
        -e frame.time_epoch \
        -e ip.src \
        -e ip.dst \
        -e _ws.col.Protocol \
        -e frame.len \
        -e _ws.col.Info \
        | awk -F',' '
            {
                # $1=No, $2=Time, $3=Src, $4=Dst, $5=Proto, $6=Len, $7=Info (rest of line)

                # Replace empty IP fields with "N/A" (for non-IP traffic like ARP/broadcasts)
                src = ($3 == "") ? "N/A" : $3
                dst = ($4 == "") ? "N/A" : $4
                
                # Truncate the Info column for better readability if it gets too long
                info = substr($7, 1, 60)

                # Format and print the line to the output log
                printf "%-8s | %-20s | %-15s | %-15s | %-10s | %-7s | %s\n", $1, $2, src, dst, $5, $6, info
            }
        ' >> "$decoded_output_log"

    echo "Decoding complete."
    echo ""
    echo "To view the human-readable log, run: cat $decoded_output_log"
    echo "To analyze the raw file in the full Wireshark GUI, run: wireshark $input_pcap"
}


# Function to analyze the decoded log file and generate a summary report
analyze_log() {
    local input_log="$1"
    local analysis_report="${input_log%.log}_report.md"
    local temp_log=$(mktemp)

    if [ ! -f "$input_log" ]; then
        echo "Error: Decoded log file '$input_log' not found."
        echo "Please run './monitor_network.sh decode' first."
        return 1
    fi
    
    # Copy the core data (skip headers/separators) to a temp file for processing
    # The sed command removes the first three lines (headers/separators)
    sed '1,3d' "$input_log" > "$temp_log"
    
    local total_packets=$(wc -l < "$temp_log")

    if [ "$total_packets" -eq 0 ]; then
        echo "Error: The log file contains no packet data."
        rm "$temp_log"
        return 1
    fi

    # Start writing the report file
    echo "Generating Analysis Report..."
    
    # Use Markdown for the output file
    echo "### Network Traffic Analysis Report" > "$analysis_report"
    echo "" >> "$analysis_report"
    echo "---" >> "$analysis_report"
    echo "**Source Log File:** \`$input_log\`" >> "$analysis_report"
    echo "**Total Packets Captured:** $total_packets" >> "$analysis_report"
    
    # 1. Top Protocols by Count
    echo "" >> "$analysis_report"
    echo "#### 1. Protocol Distribution" >> "$analysis_report"
    echo "The breakdown of traffic by network protocol:" >> "$analysis_report"
    echo "\`\`\`" >> "$analysis_report"
    # FIX: Replace gensub with two sub() calls for POSIX compatibility
    awk -F'|' '{ 
        # Remove leading spaces, then trailing spaces on field 5
        sub(/^ +/, "", $5); sub(/ +$/, "", $5);
        protocol = $5;
        if (protocol != "") { print protocol } 
    }' "$temp_log" | sort | uniq -c | sort -nr >> "$analysis_report"
    echo "\`\`\`" >> "$analysis_report"

    # 2. Top Talking Agents (IPs)
    echo "" >> "$analysis_report"
    echo "#### 2. Top 5 Most Active Local Agents (Source IPs)" >> "$analysis_report"
    echo "These agents sent the most packets:" >> "$analysis_report"
    echo "\`\`\`" >> "$analysis_report"
    # FIX: Replace gensub with two sub() calls for POSIX compatibility
    awk -F'|' '{ 
        # Remove leading spaces, then trailing spaces on field 3
        sub(/^ +/, "", $3); sub(/ +$/, "", $3);
        source_ip = $3;
        if (source_ip != "N/A" && source_ip != "") { print source_ip } 
    }' "$temp_log" | sort | uniq -c | sort -nr | head -5 >> "$analysis_report"
    echo "\`\`\`" >> "$analysis_report"

    # 3. Top External Destinations
    echo "" >> "$analysis_report"
    echo "#### 3. Top 5 External Collaboration Endpoints (Destination IPs)" >> "$analysis_report"
    echo "External IPs the local agents collaborated with (excluding local/multicast):" >> "$analysis_report"
    echo "\`\`\`" >> "$analysis_report"
    # FIX: Replace gensub with two sub() calls for POSIX compatibility
    awk -F'|' '{ 
        # Remove leading spaces, then trailing spaces on field 4
        sub(/^ +/, "", $4); sub(/ +$/, "", $4);
        dest_ip = $4;
        # Filter out N/A, empty, local addresses (192.168., 10., 172.16-31.)
        if (dest_ip != "N/A" && dest_ip != "" && dest_ip !~ /^(192\.168\.|10\.|172\.(1[6-9]|2[0-9]|3[01])\.|224\.)/) { 
            print dest_ip 
        } 
    }' "$temp_log" | sort | uniq -c | sort -nr | head -5 >> "$analysis_report"
    echo "\`\`\`" >> "$analysis_report"
    
    # 4. Non-Standard Connections (TCP/UDP, high ports)
    echo "" >> "$analysis_report"
    echo "#### 4. Anomalous Agent Connections (High-Port TCP/UDP)" >> "$analysis_report"
    echo "Connections using non-standard ports (often used for C2 or custom apps):" >> "$analysis_report"
    
    # FIX: AWK logic is updated to use sub() for trimming and the command substitution syntax 
    # is simplified to avoid shell complexity that caused the syntax error.
    NON_STANDARD_PORTS=$(
        awk -F'|' '
            BEGIN { count = 0; }
            {
                # Trim protocol field
                sub(/^ +/, "", $5); sub(/ +$/, "", $5);
                protocol = $5;
                
                # Trim info_summary field
                sub(/^ +/, "", $7); sub(/ +$/, "", $7);
                info_summary = $7;

                # Check for TCP/UDP and ensure it has a port indicator (->)
                if ((protocol == "TCP" || protocol == "UDP") && info_summary ~ /->/) {
                    # Print the required fields
                    print $1 " | " $5 " | " $3 " -> " $4 " | " $7
                    count++;
                    if (count >= 10) next; # Limit to top 10 for conciseness
                }
            }
        ' "$temp_log"
    )

    if [ -z "$NON_STANDARD_PORTS" ]; then
        echo "No non-standard TCP/UDP connections were flagged for inspection." >> "$analysis_report"
    else
        echo "\`\`\`" >> "$analysis_report"
        echo "No. | Protocol | Host (Src -> Dst) | Info Summary" >> "$analysis_report"
        echo "------------------------------------------------------------------------------------------------" >> "$analysis_report"
        echo "$NON_STANDARD_PORTS" >> "$analysis_report"
        echo "\`\`\`" >> "$analysis_report"
    fi

    echo "" >> "$analysis_report"
    echo "---" >> "$analysis_report"
    echo "Report saved to: \`$analysis_report\`"
    
    rm "$temp_log"
}

# --- MAIN SCRIPT LOGIC ---

check_tshark

if [ "$1" == "decode" ]; then
    # Action: Decode the most recent .pcap file
    
    # Check if a file was explicitly passed, otherwise find the newest one
    if [ -n "$2" ] && [ -f "$2" ]; then
        LATEST_PCAP="$2"
    else
        # Find the newest .pcap file in the current directory
        LATEST_PCAP=$(ls -t *.pcap 2>/dev/null | head -n 1)
        if [ -z "$LATEST_PCAP" ]; then
            echo "No .pcap files found to decode. Run the capture first."
            exit 1
        fi
    fi
    
    decode_capture "$LATEST_PCAP"

elif [ "$1" == "analyze" ]; then
    # Action: Analyze the most recent decoded log file
    
    # Check if a file was explicitly passed, otherwise find the newest one
    if [ -n "$2" ] && [ -f "$2" ]; then
        LATEST_LOG="$2"
    else
        # Find the newest decoded log file in the current directory
        LATEST_LOG=$(ls -t *_decoded.log 2>/dev/null | head -n 1)
        if [ -z "$LATEST_LOG" ]; then
            echo "No decoded log files found to analyze. Run 'decode' first."
            exit 1
        fi
    fi
    
    analyze_log "$LATEST_LOG"

elif [ "$1" == "help" ]; then
    echo "Usage: "
    echo "  sudo ./monitor_network.sh          - Starts network capture on the active (default route) interface."
    echo "  sudo ./monitor_network.sh all      - Starts network capture on all available interfaces."
    echo "  ./monitor_network.sh decode        - Decodes the newest .pcap file in the directory."
    echo "  ./monitor_network.sh decode <file> - Decodes a specific .pcap file."
    echo "  ./monitor_network.sh analyze       - Analyzes the newest decoded log file and generates a report."
    echo "  ./monitor_network.sh analyze <file> - Analyzes a specific decoded log file."
    
else
    # Default Action: Start the capture
    start_capture
    
    # Offer decoding immediately after capture stops
    if [ -f "$OUTPUT_PCAP" ]; then
        echo ""
        read -r -p "Capture finished. Would you like to decode the results now? (y/n): " response
        if [[ "$response" =~ ^[Yy]$ ]]; then
            decode_capture "$OUTPUT_PCAP"
            
            # Offer analysis immediately after decoding
            LOG_FILE="${OUTPUT_PCAP%.pcap}_decoded.log"
            read -r -p "Decoding complete. Would you like to analyze the log file now? (y/n): " response_analyze
            if [[ "$response_analyze" =~ ^[Yy]$ ]]; then
                analyze_log "$LOG_FILE"
            fi
        else
            echo "Decoding skipped. Run './monitor_network.sh decode $OUTPUT_PCAP' later to decode the file."
        fi
    fi
fi

# Clean up temporary timestamp variable for the log file
unset TIMESTAMP

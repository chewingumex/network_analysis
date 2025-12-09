#!/bin/bash

# --- Configuration ---
# Your custom port configuration that triggered the issue:
STANDARD_MEDIA_PORTS="5004,5005,5060,5061,8000"
GENERAL_STREAMING_PORTS="1935,554,3389,5900,5901"
# The wide range of ports you entered:
CUSTOM_BROAD_PORTS="0-1030,15000"
ALL_PORTS="$STANDARD_MEDIA_PORTS,$GENERAL_STREAMING_PORTS,$CUSTOM_BROAD_PORTS"

# Dependency Check (omitted for brevity, assume lsof is installed)
if ! command -v lsof &> /dev/null; then
    echo "Error: 'lsof' command not found."
    echo "Please install it (e.g., 'sudo apt install lsof' or 'sudo dnf install lsof')."
    exit 1
fi

echo "Scanning for processes using a wide array of network ports (0-1030, 15000, and media ports)..."
echo "--------------------------------------------------------------------------"

# Use lsof to find processes associated with the combined list of ports.
RAW_OUTPUT=$(lsof -i :$ALL_PORTS -a -n -P 2>/dev/null)

if [ -z "$RAW_OUTPUT" ]; then
    echo "No processes found actively using the specified network ports."
    echo "--- Scan Complete ---"
    exit 0
fi

# --- Parsing and Output ---

echo "Found active network connections/listeners on the specified ports:"
echo "PID | Process Name (CMD) | Protocol | Local IP:Port | Remote IP:Port | Subnet/Network"
echo "----|--------------------|----------|---------------|----------------|----------------"

# Process lsof output using a more simplified and robust AWK pattern.
# We focus on the column containing the address information (usually the last one).
echo "$RAW_OUTPUT" | awk '
# Skip header lines and empty lines
NR == 1 || $1 == "COMMAND" || NF < 9 { next }
{
    cmd = $1
    pid = $2
    name_field = $NF # The last field contains the address/name (e.g., *:5004, 1.1.1.1:5004->2.2.2.2:1234)

    # The protocol (TCP/UDP) is often the 9th field, but we check nearby fields for safety
    if ($(NF-2) ~ /TCP|UDP/) {
        protocol = $(NF-2)
    } else if ($(NF-3) ~ /TCP|UDP/) {
        protocol = $(NF-3)
    } else {
        protocol = "N/A" # Should not happen with lsof -i output
    }

    # Split the last field on "->" to determine local and remote addresses
    if (name_field ~ /->/) {
        split(name_field, conn, "->")
        local_addr = conn[1]
        
        # Remove any trailing state info (e.g., (ESTABLISHED), (LISTEN)) from the remote address
        remote_addr = conn[2]
        sub(/\(.*\)$/, "", remote_addr) 
        
    } else {
        # This is a LISTENING or UNCONNECTED socket
        local_addr = name_field
        remote_addr = "LISTEN / UNCONNECTED"
    }

    # --- Subnet Calculation ---
    # Find the IP part of the local address
    split(local_addr, ip_port, ":")
    ip = ip_port[1]

    # Simple Subnet Masking (only for IPv4 addresses)
    if (ip ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) {
        split(ip, octets, ".")
        subnet = octets[1] "." octets[2] "." octets[3] ".0/24"
    } else if (ip == "*") {
         subnet = "0.0.0.0/0 (Wildcard)"
    } else {
         subnet = "N/A or IPv6"
    }

    # Format output (PID, CMD, Protocol, Local IP:Port, Remote IP:Port, Subnet)
    printf "%s | %s | %s | %s | %s | %s\n", pid, cmd, protocol, local_addr, remote_addr, subnet

}' | sort -u

echo "--------------------------------------------------------------------------"
echo "Scan Complete."

exit 0

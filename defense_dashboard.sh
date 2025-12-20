#!/bin/bash

# ==========================================
# DEFENSE DASHBOARD - macOS Security Helper
# ==========================================
# Usage: sudo ./defense_dashboard.sh

# Colors for readability
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Check for sudo
if [ "$EUID" -ne 0 ]; then 
  echo -e "${RED}Please run as root (sudo) to see all system processes.${NC}"
  exit
fi

echo -e "${GREEN}Starting Defense Dashboard...${NC}"
echo "------------------------------------------------"

# ==========================================
# STEP 1: Interface Integrity Check
# ==========================================
echo -e "${YELLOW}[STEP 1] Checking Network Interface Integrity...${NC}"

# Check for promiscuous mode
PROMISC=$(ifconfig | grep "PROMISC")
if [ ! -z "$PROMISC" ]; then
    echo -e "${RED}ALERT: An interface is in PROMISCUOUS mode.${NC}"
    echo "$PROMISC"
    read -p "Attempt to reset interfaces? (y/n): " choice < /dev/tty
    if [ "$choice" == "y" ]; then
        ifconfig en0 down
        ifconfig en0 up
        echo "Interface reset."
    fi
else
    echo -e "${GREEN}Interfaces look normal.${NC}"
fi

# ==========================================
# STEP 2: Process & Port Audit
# ==========================================
echo -e "\n${YELLOW}[STEP 2] Auditing Active Network Processes...${NC}"

# Get listening ports
lsof -i -P -n | grep "LISTEN" | grep -v "Code Helper" | while read line; do
    CMD=$(echo $line | awk '{print $1}')
    PID=$(echo $line | awk '{print $2}')
    PORT=$(echo $line | awk '{print $9}')
    
    echo -e "\nFound: ${GREEN}$CMD${NC} (PID: $PID) on $PORT"
    
    # Prompt for decision
    read -p "Recognize this? (y/n): " confirm < /dev/tty
    if [ "$confirm" == "n" ]; then
        read -p "kill -9 $PID? (y/n): " kill_opt < /dev/tty
        if [ "$kill_opt" == "y" ]; then
            kill -9 $PID
            echo -e "${RED}Process killed.${NC}"
        else
            echo "Skipping."
        fi
    fi
done

# ==========================================
# STEP 3: Network & IoT Neighbor Scan
# ==========================================
echo -e "\n${YELLOW}[STEP 3] Scanning for Network Neighbors...${NC}"
echo "Updating ARP table..."

# Send broadcast ping silently in background
ping -c 2 255.255.255.255 >/dev/null 2>&1 &
PING_PID=$!
sleep 5
kill $PING_PID 2>/dev/null
wait $PING_PID 2>/dev/null

echo "Analyzing neighbors..."
arp -a | grep -v "incomplete" | while read line; do
    IP=$(echo $line | awk '{print $2}' | tr -d '()')
    MAC=$(echo $line | awk '{print $4}')
    IFACE=$(echo $line | awk '{print $6}')

    # Filter out local broadcasts and multicast
    if [[ "$IP" != "255.255.255.255" && "$IP" != "224.0.0.251" ]]; then
        echo -e "Device: ${GREEN}$IP${NC} [MAC: $MAC] on $IFACE"
        
        read -p "Is this a known device? (y/n): " dev_conf < /dev/tty
        if [ "$dev_conf" == "n" ]; then
            echo -e "${RED}Unknown Device Detected.${NC}"
            echo "1) Ignore"
            echo "2) Block IP locally"
            read -p "Choose: " action < /dev/tty
            
            if [ "$action" == "2" ]; then
                echo "block drop from $IP to any" | pfctl -a "com.apple/user/custom" -f - 2>/dev/null
                echo -e "${RED}Blocked communication with $IP.${NC}"
            fi
        fi
    fi
done

# ==========================================
# STEP 4: mDNS / Bonjour Anomaly Check
# ==========================================
echo -e "\n${YELLOW}[STEP 4] Checking mDNS/Bonjour Anomalies...${NC}"

# Clear temp file
echo "" > /tmp/mdns_scan.txt

echo "Listening for mDNS advertisements for 5 seconds..."
# Run dns-sd in background
dns-sd -B _services._dns-sd._udp local. > /tmp/mdns_scan.txt &
MDNS_PID=$!

# Wait 5 seconds then stop
sleep 5
kill $MDNS_PID 2>/dev/null
# Suppress the "Terminated" message
wait $MDNS_PID 2>/dev/null

if [ -s /tmp/mdns_scan.txt ]; then
    echo "Found advertised services:"
    # Parse output: Show Service Name and Type
    grep "Add" /tmp/mdns_scan.txt | awk '{print $4, $6, $7}' | sort | uniq
    echo -e "${YELLOW}Check for unauthorized 'Remote Login' or 'Screen Sharing'.${NC}"
else
    echo "No active mDNS services found."
fi

echo -e "\n${GREEN}Scan Complete. You may return to work.${NC}"

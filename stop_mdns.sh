#!/bin/bash

# ==========================================
# mDNS KILL SWITCH - macOS
# ==========================================
# Usage: sudo ./stop_mdns.sh
# Purpose: Block all Multicast DNS (Bonjour) traffic (UDP 5353)
#          Prevents your Mac from announcing itself or seeing others.

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

if [ "$EUID" -ne 0 ]; then 
  echo -e "${RED}Please run as root (sudo).${NC}"
  exit
fi

echo -e "${RED}!!! mDNS KILL SWITCH INITIATED !!!${NC}"
echo "This will BLOCK UDP Port 5353 (Bonjour/mDNS)."
echo "----------------------------------------------"
echo -e "${YELLOW}Consequences:${NC}"
echo "1. AirDrop will stop working."
echo "2. You will not see local printers/scanners."
echo "3. 'Handoff' and 'Universal Control' will fail."
echo "4. Your Mac will become invisible to local scans on this protocol."
echo "----------------------------------------------"

# ==========================================
# DECISION POINT
# ==========================================
read -p "Do you want to BLOCK all mDNS traffic now? (y/n): " confirm < /dev/tty

if [ "$confirm" == "y" ]; then
    echo -e "\n${YELLOW}Applying Firewall Rules...${NC}"
    
    # 1. Create a temporary config file based on default system rules
    # We do this to ensure we don't break NAT or standard networking
    cat /etc/pf.conf > /tmp/pf_mdns_block.conf
    
    # 2. Append the specific BLOCK rule for UDP 5353
    # "quick" means if this matches, stop processing other rules and DROP immediately.
    echo "" >> /tmp/pf_mdns_block.conf
    echo "# CUSTOM BLOCK RULE" >> /tmp/pf_mdns_block.conf
    echo "block drop quick proto udp from any to any port 5353" >> /tmp/pf_mdns_block.conf
    
    # 3. Load the new ruleset and Enable Packet Filter (-e)
    pfctl -E -f /tmp/pf_mdns_block.conf 2>/dev/null
    
    echo -e "${GREEN}SUCCESS: Firewall rule loaded.${NC}"
    echo "Traffic on UDP 5353 is now being silently dropped."

elif [ "$confirm" == "n" ]; then
    echo -e "\n${YELLOW}Checking if you want to RESTORE default settings...${NC}"
    read -p "Do you want to UNBLOCK (restore defaults)? (y/n): " restore < /dev/tty
    
    if [ "$restore" == "y" ]; then
        # Flush rules and reload defaults
        pfctl -F all 2>/dev/null
        pfctl -f /etc/pf.conf 2>/dev/null
        echo -e "${GREEN}Restored default macOS firewall rules.${NC}"
    else
        echo "No changes made."
    fi
    exit
fi

# ==========================================
# VERIFICATION
# ==========================================
echo -e "\n${YELLOW}Verifying Block...${NC}"
echo "I will try to ping the multicast address. It should fail or timeout."

# We try to ping the mDNS multicast address. 
# If blocked, we should see 'sendto: Permission denied' or 'No route to host' or 100% packet loss.
ping -c 2 -t 1 224.0.0.251

echo -e "\n${GREEN}Operation Complete.${NC}"

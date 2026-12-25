# Helpers for netcheck. Works with the bash 3.2 that ships with macOS.

MAC_PREFIXES="${MAC_PREFIXES:-/opt/homebrew/share/nmap/nmap-mac-prefixes}"

die()  { echo "Error: $*" >&2; exit 2; }
need() { command -v "$1" >/dev/null || die "'$1' is required. ${2:-}"; }

# ---- addresses -------------------------------------------------------------

ip_to_int() { local a b c d; IFS=. read -r a b c d <<<"$1"; echo $(( (a<<24) + (b<<16) + (c<<8) + d )); }
int_to_ip() { echo "$(( ($1>>24)&255 )).$(( ($1>>16)&255 )).$(( ($1>>8)&255 )).$(( $1&255 ))"; }

# is_private <ip>: true for home/office ranges only
is_private() {
    [[ "$1" =~ ^10\. || "$1" =~ ^192\.168\. || "$1" =~ ^172\.(1[6-9]|2[0-9]|3[01])\. ]]
}

# host_range <ip> <hex netmask>  ->  "first last" as integers. Stops above 1024 addresses.
host_range() {
    local ip mask net bcast
    ip=$(ip_to_int "$1"); mask=$(( $2 ))
    net=$(( ip & mask )); bcast=$(( net | (~mask & 0xffffffff) ))
    [ $(( bcast - net )) -gt 1024 ] && return 1
    [ $(( bcast - net )) -lt 3 ] && return 1
    echo "$(( net + 1 )) $(( bcast - 1 ))"
}

# norm_mac: macOS drops leading zeros (0:1b:...); put them back, lower case
norm_mac() {
    awk -F: 'NF == 6 { for (i = 1; i <= 6; i++) printf "%s%s", (length($i) == 1 ? "0" : "") tolower($i), (i < 6 ? ":" : "\n") }' <<<"$1"
}

# add_vendor: stdin "ip mac" -> "ip<TAB>mac<TAB>vendor", with one read of nmap's list
add_vendor() {
    local list="$MAC_PREFIXES"; [ -r "$list" ] || list=/dev/null
    awk -v list="$list" '
        BEGIN { while ((getline line < list) > 0) {
                    p = substr(line, 1, 6); v[p] = substr(line, 8) } }
        {   p = $2; gsub(/:/, "", p); p = toupper(substr(p, 1, 6))
            if (p in v) name = v[p]
            else if (substr($2, 2, 1) ~ /[26ae]/) name = "(private address: maker hidden, normal for phones)"
            else name = "(unknown maker)"
            print $1 "\t" $2 "\t" name }'
}

# ---- parsers (stdin -> stdout) ----------------------------------------------

# parse_arp <interface>: "ip mac" for real devices
parse_arp() {
    awk -v ifc="$1" '$0 ~ (" on " ifc " ") && !/incomplete|permanent/ {
        ip = $2; gsub(/[()]/, "", ip)
        if ($4 != "ff:ff:ff:ff:ff:ff" && ip !~ /^(22[4-9]|23[0-9]|255)\./) print ip, $4 }' |
    while read -r ip mac; do mac=$(norm_mac "$mac"); [ -n "$mac" ] && echo "$ip $mac"; done
}

# parse_nmap: "ip<TAB>port<TAB>service and version" for open ports
parse_nmap() {
    awk '/^Nmap scan report for/ { ip = $NF; gsub(/[()]/, "", ip) }
         /^[0-9]+\/(tcp|udp)[ \t]+open/ {
            split($1, p, "/"); $1 = ""; $2 = ""; sub(/^ +/, ""); print ip "\t" p[1] "\t" $0 }'
}

# parse_browse: "type<TAB>name" from dns-sd -B output
parse_browse() {
    awk '$2 == "Add" { type = $6; for (i = 1; i <= 6; i++) sub(/^[ \t]*[^ \t]+[ \t]+/, ""); print type "\t" $0 }' | sort -u
}

# parse_audio: "pid<TAB>direction" from pmset -g assertions
parse_audio() {
    awk '/^[ \t]*pid [0-9]+\(/ { audio = /coreaudiod/; dir = "playing" ; if (/audio-in/) dir = "microphone" }
         audio && /Resources:/ { dir = (/audio-in/ ? (/audio-out/ ? "microphone+playing" : "microphone") : "playing"); if (p) d[p] = dir }
         audio && /Created for PID:/ { p = $NF; gsub(/[^0-9]/, "", p); if (!(p in d)) d[p] = dir }
         END { for (p in d) print p "\t" d[p] }' | sort -n
}

# ---- this Mac ----------------------------------------------------------------

# signer <path>: who signed a program
signer() {
    [ -e "$1" ] || { echo "MISSING FILE"; return; }
    local out; out=$(codesign -dv --verbose=2 "$1" 2>&1)
    case "$out" in
        *"Authority=Software Signing"*|*"Authority=macOS Software Signing"*) echo "Apple" ;;
        *"Authority="*) sed -n 's/^Authority=//p' <<<"$out" | head -1 | sed 's/^Developer ID Application: //' ;;
        *"Signature=adhoc"*) echo "ad-hoc (no identity)" ;;
        *) echo "UNSIGNED" ;;
    esac
}

# launch_program <plist>: the program a startup item runs
launch_program() {
    [ -r "$1" ] || { echo "(needs admin rights to read)"; return; }
    /usr/libexec/PlistBuddy -c "Print :Program" "$1" 2>/dev/null ||
        /usr/libexec/PlistBuddy -c "Print :ProgramArguments:0" "$1" 2>/dev/null || echo "(none)"
}

net_info() {   # sets IFACE GATEWAY MY_IP MASK
    IFACE=$(route -n get default 2>/dev/null | awk '/interface:/ {print $2}')
    GATEWAY=$(route -n get default 2>/dev/null | awk '/gateway:/ {print $2}')
    [ -n "$IFACE" ] || die "no network connection."
    read -r MY_IP MASK < <(ifconfig "$IFACE" | awk '$1 == "inet" {print $2, $4; exit}')
    [ -n "${MY_IP:-}" ] || die "$IFACE has no IPv4 address (is a VPN on?)."
}

#!/bin/bash
# Offline tests: no network, no sudo, no changes to the Mac. Takes a second or two.
cd "$(dirname "$0")/.." || exit 2
. ./lib.sh
fail=0; n=0
eq() { n=$((n + 1)); if [ "$2" = "$3" ]; then echo "ok   $1"; else fail=1; printf 'FAIL %s\n  expected: %q\n  got:      %q\n' "$1" "$2" "$3"; fi; }
T=$'\t'

eq "ip round trip" 192.168.1.106 "$(int_to_ip "$(ip_to_int 192.168.1.106)")"
range() { local r; r=$(host_range "$1" "$2") || { echo refused; return; }; set -- $r; echo "$(int_to_ip "$1")-$(int_to_ip "$2")"; }
eq "/24 range" 192.168.1.1-192.168.1.254 "$(range 192.168.1.106 0xffffff00)"
eq "/22 range" 10.0.4.1-10.0.7.254 "$(range 10.0.5.9 0xfffffc00)"
eq "/16 refused" refused "$(range 10.0.5.9 0xffff0000)"
eq "/32 refused" refused "$(range 10.0.5.9 0xffffffff)"
for ip in 10.1.2.3 172.16.0.1 172.31.9.9 192.168.0.5; do is_private $ip; eq "private $ip" 0 $?; done
for ip in 8.8.8.8 172.32.0.1 172.15.0.1 100.64.0.1 192.169.1.1; do is_private $ip; eq "not private $ip" 1 $?; done
eq "mac zeros restored" 3c:07:0b:00:0a:ff "$(norm_mac 3c:7:B:0:a:ff)"
eq "bad mac dropped" "" "$(norm_mac '(incomplete)')"

arp_out='? (192.168.1.1) at 0:0:5e:0:53:1 on en0 ifscope [ethernet]
? (192.168.1.7) at (incomplete) on en0 ifscope [ethernet]
? (192.168.1.9) at 1:2:3:4:5:6 on en5 ifscope [ethernet]
? (192.168.1.106) at 2:0:5e:0:53:2 on en0 ifscope permanent [ethernet]
? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope [ethernet]'
eq "arp keeps real devices only" "192.168.1.1 00:00:5e:00:53:01" "$(parse_arp en0 <<<"$arp_out")"

MAC_PREFIXES=$(mktemp); trap 'rm -f "$MAC_PREFIXES"' EXIT; echo "38420B Sonos Inc" >"$MAC_PREFIXES"
eq "vendor found" "10.0.0.2${T}38:42:0b:01:02:03${T}Sonos Inc" "$(add_vendor <<<"10.0.0.2 38:42:0b:01:02:03")"
eq "private address noted" yes "$(add_vendor <<<"10.0.0.3 72:00:5e:00:53:03" | grep -q 'private address' && echo yes)"
eq "unknown maker" "(unknown maker)" "$(add_vendor <<<"10.0.0.4 00:00:01:01:02:03" | cut -f3)"

nmap_out='Nmap scan report for router.lan (192.168.1.1)
PORT   STATE SERVICE VERSION
53/tcp open  domain  PowerDNS Recursor 5.2.2
80/tcp closed http
Nmap scan report for 192.168.1.9
8009/tcp open  ssl/castv2 Ninja Sphere'
eq "nmap parsing" "192.168.1.1${T}53${T}domain PowerDNS Recursor 5.2.2
192.168.1.9${T}8009${T}ssl/castv2 Ninja Sphere" "$(parse_nmap <<<"$nmap_out")"

browse='Browsing for _ipp._tcp.local
Timestamp     A/R    Flags  if Domain               Service Type         Instance Name
10:00:00.000  Add        2  14 local.               _ipp._tcp.           HP Laser MFP 135w
10:00:00.100  Rmv        0  14 local.               _ipp._tcp.           Old Printer'
eq "bonjour names with spaces" "_ipp._tcp.${T}HP Laser MFP 135w" "$(parse_browse <<<"$browse")"

audio='Listed by owning process:
   pid 300(coreaudiod): [0x1] 00:01:00 PreventUserIdleSystemSleep named: "com.apple.audio.x.context.preventuseridlesleep"
	Created for PID: 512.
	Resources: audio-out BuiltInSpeakerDevice
   pid 300(coreaudiod): [0x2] 00:01:00 PreventUserIdleSystemSleep named: "y"
	Created for PID: 77.
	Resources: audio-in BuiltInMicrophoneDevice
   pid 400(caffeinate): [0x3] 00:01:00 PreventUserIdleSystemSleep named: "z"
	Created for PID: 999.'
eq "audio direction per program" "77${T}microphone
512${T}playing" "$(parse_audio <<<"$audio")"

eq "apple signature" Apple "$(signer /bin/ls)"
eq "missing program" "MISSING FILE" "$(signer /no/such/file)"
eq "script is unsigned" UNSIGNED "$(signer "$PWD/lib.sh")"
bash -n netcheck; eq "netcheck syntax" 0 $?
./netcheck nonsense >/dev/null 2>&1; eq "unknown command exits 2" 2 $?
./netcheck capture 9999 >/dev/null 2>&1; eq "capture limit exits 2" 2 $?

echo; [ $fail = 0 ] && echo "All $n tests passed." || echo "Some tests failed."
exit $fail

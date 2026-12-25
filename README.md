# netcheck

Shows what is on your network and what has changed on this Mac. It runs without `sudo`
and only changes anything if you use the `bonjour` or `sharing` commands.

    ./netcheck baseline     save the current state as "known good"
    ./netcheck check        settings, plus anything that changed since then
    ./netcheck help         everything else

Needs macOS. `scan` also needs `brew install nmap`; `capture` needs `brew install wireshark`.

## How to use it
1. Finish any updates or clean-up, restart, then run `baseline`.
2. Run `check` about once a month, or after installing something. More often adds nothing.
3. If `check` lists a change you made, run `baseline` again.

## What the results mean
- A change is a prompt to look, not proof of a problem. Updates cause most of them.
- An open port shows a feature is on. It cannot show what a device is being used for.
- Maker names come from the hardware ID. Phones hide theirs on purpose.
- It cannot prove a Mac is clean: malware with full control could hide from it.
- `devices` and `scan` stay on your own network and never touch your provider's or anyone else's.

Results are kept in `data/`, which git ignores. Recordings made by `capture` are deleted when it ends.

## Replaced scripts
| Old | Now |
|---|---|
| `multi-ho*`, `monitor_network-v4`, `streaming_detection` | `devices`, `scan`, `services` |
| `host_investigator` | `capture`, `scan` |
| `network_audio_scan_broad`, `defense_dashboard` | `ports`, `check` |
| `audio`, `sound_accesor` | `audio` |
| `stop_mdns` | `bonjour` |
| `diasble_service` | `sharing` |
| `kexts`, `loop` | `check` (lists only; never loads or unloads anything) |

`monitor_network.sh` is kept for full recordings you want to open in Wireshark. Its files can
contain private data, so delete them when you are done.

Tests: `tests/run.sh`

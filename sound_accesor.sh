#!/bin/bash

echo "---------------------------------------------------------"
echo "Searching for processes accessing Sound In/Out..."
echo "Timestamp: $(date)"
echo "---------------------------------------------------------"

# 1. Check for processes using ALSA device nodes (/dev/snd/*)
# This captures direct hardware access.
echo "[1] Hardware Device Access (ALSA):"
SOUND_PROCS=$(lsof /dev/snd/* 2>/dev/null | awk 'NR>1 {print $1, $2, $3}' | sort -u)

if [ -z "$SOUND_PROCS" ]; then
    echo "No direct hardware access detected."
else
    printf "%-15s %-10s %-10s\n" "COMMAND" "PID" "USER"
    echo "$SOUND_PROCS" | while read -r line; do
        printf "%-15s %-10s %-10s\n" $line
    done
fi

echo ""

# 2. Check for PulseAudio/PipeWire streams
# This captures software-level streams (browsers, music players, etc.)
echo "[2] Active Software Streams (wpctl/pactl):"
if command -v wpctl >/dev/null 2>&1; then
    # Modern systems (Fedora, Ubuntu 22.10+) use PipeWire/wpctl
    wpctl status | grep -A 5 "Streams:" | grep "peer"
elif command -v pactl >/dev/null 2>&1; then
    # Traditional PulseAudio systems
    pactl list sink-inputs | grep -E "application.name|client"
    pactl list source-outputs | grep -E "application.name|client"
else
    echo "PulseAudio/PipeWire tools not found."
fi

echo "---------------------------------------------------------"
echo "Audit complete."

#!/bin/bash

# Terminate all processes currently producing or capturing audio.
# Since 'pactl' is not available, this script uses 'lsof' to find processes
# that have open file descriptors to system sound devices (/dev/snd/*).
#
# NOTE: This method is less precise than 'pactl' as it targets lower-level
# ALSA/OSS device access and may not catch all modern PulseAudio/PipeWire clients.

# Dependency Check: Check for 'lsof'
if ! command -v lsof &> /dev/null; then
    echo "Error: 'lsof' command not found."
    echo "This script requires the 'lsof' utility to find processes accessing audio devices."
    echo ""
    echo "=========================================================="
    echo "To fix this, you need to install the 'lsof' package."
    echo "Please run the appropriate command for your Linux distribution:"
    echo ""
    echo "  - Debian/Ubuntu: sudo apt install lsof"
    echo "  - Fedora/RHEL:   sudo dnf install lsof"
    echo "  - Arch/Manjaro:  sudo pacman -S lsof"
    echo ""
    echo "After installation, try running the script again."
    echo "=========================================================="
    exit 1
fi

echo "Searching for processes accessing system sound devices (/dev/snd/*)..."

# Use lsof to find processes that have open files related to sound devices.
# -t: output PIDs only
# 2>/dev/null: Suppress permission denied errors that may occur for root processes
RAW_PIDS=$(lsof -t /dev/snd/* 2>/dev/null)

# Clean up PIDs: unique them and ensure they are valid numbers
ALL_PIDS=$(echo "$RAW_PIDS" | sort -u | grep -E '^[0-9]+$')

if [ -z "$ALL_PIDS" ]; then
    echo "No processes found accessing /dev/snd/* devices."
else
    echo "Found PIDs accessing audio devices: $ALL_PIDS"
    echo "Attempting to terminate processes gracefully (SIGTERM)..."

    # Iterate through each PID and send the SIGTERM signal
    for pid in $ALL_PIDS; do
        # Check if the process exists before killing
        if ps -p "$pid" > /dev/null; then
            if kill -TERM "$pid" 2>/dev/null; then
                # If kill succeeds, fetch the process name for reporting
                process_name=$(ps -p "$pid" -o comm= | head -n 1)
                echo "Successfully sent termination signal to PID $pid ($process_name)."
            else
                # If kill fails (e.g., permissions issue)
                echo "Warning: Could not terminate PID $pid. (May require 'sudo')."
            fi
        # else: Process may have already exited between lsof and kill check
        fi
    done
    echo "Termination attempt complete."
fi

exit 0

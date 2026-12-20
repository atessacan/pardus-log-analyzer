#!/bin/bash

# ---------- Settings ----------
LOG_FILE=/var/log/auth.log
FAILED_PASSWORD_PATTERN='unix_chkpwd\[[0-9]+\]: password check failed'
SSH_FAILED_PATTERN='sshd(-session)?\[[0-9]+\]: Failed password'
SCRIPT_DIR=$(dirname "$0")
REPORT_DIR="$SCRIPT_DIR/reports"
REPORT_FILE="$REPORT_DIR/report_$(date +%Y-%m-%d).txt"
LOG_DIR="$SCRIPT_DIR/logs"
TOOL_LOG_FILE="$LOG_DIR/analyzer.log"

# ---------- Logging ----------

# Writes a timestamped line to the tool's own log file
log_message() {
    echo "$(date "+%Y-%m-%d %H:%M:%S") $1" >> "$TOOL_LOG_FILE"
}

# Writes an error to stderr and to the tool's log file
log_error() {
    echo "Error: $1" >&2
    log_message "ERROR: $1"
}

# ---------- Checks ----------

# Stops the script if it is not run as root
check_root() {
    local CURRENT_UID=$(id -u)
    if [ "$CURRENT_UID" -ne 0 ]
    then
        # Only stderr here: a normal user cannot write to the log directory
        echo "Error: This tool must be run with root privileges. Please run it with sudo: sudo $0" >&2
        exit 1
    fi
}

# Stops the script if the log file to analyze does not exist
check_file_exists() {
    if [ ! -f "$LOG_FILE" ]
    then
        log_error "Log file not found: $LOG_FILE"
        echo "If rsyslog is not installed, install it with: sudo apt install rsyslog" >&2
        echo "If rsyslog is installed, make sure it is running: systemctl status rsyslog" >&2
        exit 1
    fi
}

# Stops the script if the log file to analyze is empty
check_file_not_empty() {
    if [ ! -s "$LOG_FILE" ]
    then
        log_error "Log file is empty: $LOG_FILE"
        echo "rsyslog may not be running. Check it with: systemctl status rsyslog" >&2
        exit 1
    fi
}

# ---------- Analysis ----------

# Total failed password attempts, split into local and remote (SSH)
count_failed_password_attempts() {
    local total_count=$(grep -aE "$FAILED_PASSWORD_PATTERN" "$LOG_FILE" | wc -l)
    local ssh_count=$(grep -aE "$SSH_FAILED_PATTERN" "$LOG_FILE" | wc -l)
    local local_count=$((total_count - ssh_count))
    echo "Total failed password attempts: $total_count"
    echo "  - Local (sudo / login): $local_count"
    echo "  - Remote (SSH): $ssh_count"
}

# Failed attempts per target account
count_failed_attempts_by_user() {
    echo "Failed password attempts by user:"
    grep -aE "$FAILED_PASSWORD_PATTERN" "$LOG_FILE" | awk '{print $NF}' | tr -d '()' | sort | uniq -c
}

# Failed SSH attempts per source IP, most active first
count_failed_attempts_by_ip() {
    echo "Failed SSH attempts by IP:"
    grep -aE "$SSH_FAILED_PATTERN" "$LOG_FILE" | awk '{print $(NF-3)}' | sort | uniq -c | sort -nr
}

# Builds the full report
generate_report() {
    count_failed_password_attempts
    count_failed_attempts_by_user
    count_failed_attempts_by_ip
}

# ---------- Main ----------
check_root
mkdir -p "$LOG_DIR"
log_message "Analysis started"
check_file_exists
check_file_not_empty
mkdir -p "$REPORT_DIR"
generate_report > "$REPORT_FILE"
echo "Report saved to: $REPORT_FILE"
log_message "Report saved to: $REPORT_FILE"
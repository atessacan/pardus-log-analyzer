#!/bin/bash

# ---------- Default settings ----------
# These values are used if config.conf is missing.
LOG_FILE=/var/log/auth.log
HIGH_THRESHOLD=10
TRUSTED_IPS=()

FAILED_PASSWORD_PATTERN='unix_chkpwd\[[0-9]+\]: password check failed'
SSH_FAILED_PATTERN='sshd(-session)?\[[0-9]+\]: Failed password'
SSH_SUCCESS_PATTERN='sshd(-session)?\[[0-9]+\]: Accepted (password|publickey)'
SUDO_UNAUTHORIZED_PATTERN='sudo(\[[0-9]+\])?: +[^ ]+ : user NOT in sudoers'
DATE_FORMAT_PATTERN='^[0-9]{4}-[0-9]{2}-[0-9]{2}$'

SCRIPT_DIR=$(dirname "$0")
CONFIG_FILE="$SCRIPT_DIR/config.conf"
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

# ---------- Configuration ----------

# Reads settings from config.conf; keeps the defaults if it is missing
load_config() {
    if [ -f "$CONFIG_FILE" ]
    then
        source "$CONFIG_FILE"
        log_message "Config loaded: $CONFIG_FILE"
    else
        log_message "Config file not found, using defaults"
    fi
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

# Stops the script if the given text is not a date in YYYY-MM-DD format
check_date_format() {
    if [[ ! "$1" =~ $DATE_FORMAT_PATTERN ]]
    then
        log_error "Invalid date: '$1'. Use the YYYY-MM-DD format, for example 2026-12-20"
        exit 1
    fi
}

# Common steps before any analysis: root check, log directory, config, log file checks
prepare() {
    check_root
    mkdir -p "$LOG_DIR"
    load_config
    check_file_exists
    check_file_not_empty
}

# ---------- Helpers ----------

# Returns 0 (true) if the given IP is in the TRUSTED_IPS array
is_trusted_ip() {
    local ip="$1"
    local trusted
    for trusted in "${TRUSTED_IPS[@]}"
    do
        if [ "$ip" = "$trusted" ]
        then
            return 0
        fi
    done
    return 1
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

# Failed SSH attempts per source IP, with a severity label
# GREEN: trusted IP, RED: at or above HIGH_THRESHOLD, YELLOW: below it
count_failed_attempts_by_ip() {
    echo "Failed SSH attempts by IP:"
    grep -aE "$SSH_FAILED_PATTERN" "$LOG_FILE" | awk '{print $(NF-3)}' | sort | uniq -c | sort -nr |
    while read -r count ip
    do
        if is_trusted_ip "$ip"
        then
            level="GREEN"
        elif [ "$count" -ge "$HIGH_THRESHOLD" ]
        then
            level="RED"
        else
            level="YELLOW"
        fi
        echo "  [$level] $ip: $count attempts"
    done
}

# Successful SSH logins per source IP
# A successful login from an untrusted IP is the most dangerous case: RED
count_successful_logins_by_ip() {
    echo "Successful SSH logins by IP:"
    grep -aE "$SSH_SUCCESS_PATTERN" "$LOG_FILE" | awk '{print $(NF-3)}' | sort | uniq -c | sort -nr |
    while read -r count ip
    do
        if is_trusted_ip "$ip"
        then
            level="GREEN"
        else
            level="RED"
        fi
        echo "  [$level] $ip: $count logins"
    done
}

# Users who tried sudo without being in the sudo group (YELLOW)
count_unauthorized_sudo() {
    echo "Unauthorized sudo attempts:"
    grep -aE "$SUDO_UNAUTHORIZED_PATTERN" "$LOG_FILE" | awk '{print $4}' | sort | uniq -c |
    while read -r count user
    do
        echo "  [YELLOW] $user: $count attempts"
    done
}

# Builds the full report
generate_report() {
    echo "Pardus Log Analyzer report - $(date "+%Y-%m-%d %H:%M:%S")"
    echo "Analyzed file: $LOG_FILE"
    echo ""
    count_failed_password_attempts
    echo ""
    count_failed_attempts_by_user
    echo ""
    count_failed_attempts_by_ip
    echo ""
    count_successful_logins_by_ip
    echo ""
    count_unauthorized_sudo
}

# ---------- Actions ----------

# --report: writes today's report to the reports directory
run_report() {
    prepare
    log_message "Report started"
    mkdir -p "$REPORT_DIR"
    generate_report > "$REPORT_FILE"
    echo "Report saved to: $REPORT_FILE"
    log_message "Report saved to: $REPORT_FILE"
}

# --search KEYWORD: prints the log lines that contain the keyword (case-insensitive)
run_search() {
    local keyword="$1"
    if [ -z "$keyword" ]
    then
        echo "Error: --search needs a keyword. Example: sudo $0 --search sshd" >&2
        exit 1
    fi
    prepare
    log_message "Search started: $keyword"
    local match_count=$(grep -aiF -- "$keyword" "$LOG_FILE" | wc -l)
    echo "Lines containing '$keyword' in $LOG_FILE: $match_count"
    grep -aiF -- "$keyword" "$LOG_FILE"
}

# --date-range FROM TO: prints the log lines between two dates (YYYY-MM-DD)
run_date_range() {
    local from_date="$1"
    local to_date="$2"
    if [ -z "$from_date" ] || [ -z "$to_date" ]
    then
        echo "Error: --date-range needs two dates. Example: sudo $0 --date-range 2026-12-01 2026-12-20" >&2
        exit 1
    fi
    prepare
    check_date_format "$from_date"
    check_date_format "$to_date"
    log_message "Date range filter: $from_date to $to_date"
    # The first 10 characters of each line are the date (YYYY-MM-DD).
    # In this format, comparing dates as text gives the correct order.
    awk -v from="$from_date" -v to="$to_date" \
        'substr($1, 1, 10) >= from && substr($1, 1, 10) <= to' "$LOG_FILE"
}

# --help: shows how to use the tool
show_help() {
    echo "Usage: sudo $0 [OPTION]"
    echo ""
    echo "Options:"
    echo "  --report                 Analyze the log file and save today's report"
    echo "  --search KEYWORD         Show log lines that contain KEYWORD"
    echo "  --date-range FROM TO     Show log lines between two dates (YYYY-MM-DD)"
    echo "  --help                   Show this help message"
}

# ---------- Main ----------
case "$1" in
    --report)
        run_report
        ;;
    --search)
        run_search "$2"
        ;;
    --date-range)
        run_date_range "$2" "$3"
        ;;
    --help | "")
        show_help
        ;;
    *)
        echo "Error: Unknown option: $1" >&2
        show_help >&2
        exit 1
        ;;
esac
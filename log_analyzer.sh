#!/bin/bash

# ---------- Default settings ----------
# These values are used if config.conf is missing.
LOG_FILE=/var/log/auth.log
HIGH_THRESHOLD=10
TRUSTED_IPS=()
CRON_SCHEDULE="0 8 * * *"

FAILED_PASSWORD_PATTERN='unix_chkpwd\[[0-9]+\]: password check failed'
SSH_FAILED_PATTERN='sshd(-session)?\[[0-9]+\]: Failed password'
SSH_SUCCESS_PATTERN='sshd(-session)?\[[0-9]+\]: Accepted (password|publickey)'
SUDO_UNAUTHORIZED_PATTERN='sudo(\[[0-9]+\])?: +[^ ]+ : user NOT in sudoers'
DATE_FORMAT_PATTERN='^[0-9]{4}-[0-9]{2}-[0-9]{2}$'

SCRIPT_DIR=$(dirname "$0")
# Full path of this script; cron needs it because it does not know "./"
SCRIPT_PATH="$(cd "$SCRIPT_DIR" && pwd)/$(basename "$0")"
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

# Stops the script if a required program is not installed
check_dependency() {
    local program="$1"
    local package="$2"
    if ! command -v "$program" > /dev/null 2>&1
    then
        log_error "'$program' is not installed. Install it with: sudo apt install $package"
        exit 1
    fi
}

# Root check, log directory and config (no log file needed)
prepare_basic() {
    check_root
    mkdir -p "$LOG_DIR"
    load_config
}

# Everything an analysis needs: basic steps plus log file checks
prepare() {
    prepare_basic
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
    if [[ "$from_date" > "$to_date" ]]
    then
        log_error "Start date ($from_date) is after end date ($to_date)."
        exit 1
    fi
    log_message "Date range filter: $from_date to $to_date"
    # The first 10 characters of each line are the date (YYYY-MM-DD).
    # In this format, comparing dates as text gives the correct order.
    awk -v from="$from_date" -v to="$to_date" \
        'substr($1, 1, 10) >= from && substr($1, 1, 10) <= to' "$LOG_FILE"
}

# ---------- Cron ----------

# The cron line this tool adds
cron_line() {
        echo "$CRON_SCHEDULE $SCRIPT_PATH --report >> $(dirname "$SCRIPT_PATH")/logs/cron.log 2>> $(dirname "$SCRIPT_PATH")/logs/cron_error.log"
}

# Returns 0 (true) if our job is already in root's crontab
cron_job_exists() {
    crontab -l 2>/dev/null | grep -qF "$SCRIPT_PATH --report"
}

# --cron-add: schedules the daily report
run_cron_add() {
    prepare_basic
    check_dependency crontab cron
    if cron_job_exists
    then
        echo "The daily report is already scheduled:"
        crontab -l | grep -F "$SCRIPT_PATH --report"
        return
    fi
    # Old list + our new line, given back to crontab as the new list
    if (crontab -l 2>/dev/null; cron_line) | crontab -
    then
        echo "Daily report scheduled: $(cron_line)"
        log_message "Cron job added: $(cron_line)"
    else
        log_error "Could not add the cron job"
        exit 1
    fi
}

# --cron-remove: removes the scheduled daily report
run_cron_remove() {
    prepare_basic
    check_dependency crontab cron
    if ! cron_job_exists
    then
        echo "No scheduled report found."
        return
    fi
    # Every line except ours, given back to crontab
    if crontab -l | grep -vF "$SCRIPT_PATH --report" | crontab -
    then
        echo "Scheduled report removed."
        log_message "Cron job removed"
    else
        log_error "Could not remove the cron job"
        exit 1
    fi
}

# --cron-status: shows whether the daily report is scheduled
run_cron_status() {
    prepare_basic
    if cron_job_exists
    then
        echo "The daily report is scheduled:"
        crontab -l | grep -F "$SCRIPT_PATH --report"
    else
        echo "The daily report is not scheduled."
    fi
}

# --help: shows how to use the tool
show_help() {
    echo "Usage: sudo $0 [OPTION]"
    echo ""
    echo "Options:"
    echo "  --report                 Analyze the log file and save today's report"
    echo "  --search KEYWORD         Show log lines that contain KEYWORD"
    echo "  --date-range FROM TO     Show log lines between two dates (YYYY-MM-DD)"
    echo "  --cron-add               Schedule the daily report with cron"
    echo "  --cron-remove            Remove the scheduled daily report"
    echo "  --cron-status            Show whether the daily report is scheduled"
    echo "  --tui                    Open the terminal menu (whiptail)"
    echo "  --gui                    Open the graphical menu (Zenity), run with: sudo -E $0 --gui"
    echo "  --help                   Show this help message"
}

# ---------- TUI (whiptail) ----------

# Shows a text file in a scrollable whiptail window
tui_show_file() {
    whiptail --title "$1" --scrolltext --textbox "$2" 25 100
}

# --tui: terminal menu; every option calls the same functions as the CLI
run_tui() {
    prepare_basic
    check_dependency whiptail whiptail
    local output_file=$(mktemp)
    local choice keyword from_date to_date

    while true
    do
        # whiptail writes the answer to stderr; 3>&1 1>&2 2>&3 swaps the channels so $( ) can catch it
        choice=$(whiptail --title "Pardus Log Analyzer" --menu "Choose an action:" 20 70 8 \
            "1" "Create today's report" \
            "2" "Show today's report" \
            "3" "Search by keyword" \
            "4" "Filter by date range" \
            "5" "Schedule daily report (cron)" \
            "6" "Remove scheduled report (cron)" \
            "7" "Show cron status" \
            "8" "Exit" \
            3>&1 1>&2 2>&3) || break

        # Each action runs in ( ) so an "exit 1" inside it does not close the menu
        case "$choice" in
            1)
                ( run_report ) > "$output_file" 2>&1
                tui_show_file "Create report" "$output_file"
                ;;
            2)
                if [ -f "$REPORT_FILE" ]
                then
                    tui_show_file "Today's report" "$REPORT_FILE"
                else
                    whiptail --title "Report" --msgbox "There is no report for today yet. Create one first." 8 60
                fi
                ;;
            3)
                keyword=$(whiptail --title "Search" --inputbox "Keyword to search:" 8 60 3>&1 1>&2 2>&3) || continue
                ( run_search "$keyword" ) > "$output_file" 2>&1
                tui_show_file "Search: $keyword" "$output_file"
                ;;
            4)
                from_date=$(whiptail --title "Date range" --inputbox "Start date (YYYY-MM-DD):" 8 60 3>&1 1>&2 2>&3) || continue
                to_date=$(whiptail --title "Date range" --inputbox "End date (YYYY-MM-DD):" 8 60 "$(date +%Y-%m-%d)" 3>&1 1>&2 2>&3) || continue
                ( run_date_range "$from_date" "$to_date" ) > "$output_file" 2>&1
                tui_show_file "Lines from $from_date to $to_date" "$output_file"
                ;;
            5)
                ( run_cron_add ) > "$output_file" 2>&1
                tui_show_file "Schedule report" "$output_file"
                ;;
            6)
                ( run_cron_remove ) > "$output_file" 2>&1
                tui_show_file "Remove schedule" "$output_file"
                ;;
            7)
                ( run_cron_status ) > "$output_file" 2>&1
                tui_show_file "Cron status" "$output_file"
                ;;
            8)
                break
                ;;
        esac
    done

    rm -f "$output_file"
    clear
}

# ---------- GUI (Zenity) ----------

# Shows a text file in a scrollable Zenity window
gui_show_file() {
    zenity --text-info --title="$1" --filename="$2" --width=900 --height=550 2>/dev/null
}

# --gui: graphical menu; every option calls the same functions as the CLI
run_gui() {
    prepare_basic
    check_dependency zenity zenity
    if [ -z "$DISPLAY" ]
    then
        log_error "No graphical session found. Run the GUI with: sudo -E $0 --gui"
        exit 1
    fi
    local output_file=$(mktemp)
    local choice keyword from_date to_date

    while true
    do
        choice=$(zenity --list --title="Pardus Log Analyzer" --text="Choose an action:" \
            --column="Action" \
            "Create today's report" \
            "Show today's report" \
            "Search by keyword" \
            "Filter by date range" \
            "Schedule daily report (cron)" \
            "Remove scheduled report (cron)" \
            "Show cron status" \
            --width=420 --height=380 2>/dev/null) || break

        # Each action runs in ( ) so an "exit 1" inside it does not close the menu
        case "$choice" in
            "Create today's report")
                ( run_report ) > "$output_file" 2>&1
                gui_show_file "Create report" "$output_file"
                ;;
            "Show today's report")
                if [ -f "$REPORT_FILE" ]
                then
                    gui_show_file "Today's report" "$REPORT_FILE"
                else
                    zenity --info --title="Report" --text="There is no report for today yet. Create one first." 2>/dev/null
                fi
                ;;
            "Search by keyword")
                keyword=$(zenity --entry --title="Search" --text="Keyword to search:" 2>/dev/null) || continue
                ( run_search "$keyword" ) > "$output_file" 2>&1
                gui_show_file "Search: $keyword" "$output_file"
                ;;
            "Filter by date range")
                from_date=$(zenity --calendar --title="Date range" --text="Choose the start date" \
                    --date-format=%Y-%m-%d 2>/dev/null) || continue
                to_date=$(zenity --calendar --title="Date range" --text="Choose the end date" \
                    --date-format=%Y-%m-%d 2>/dev/null) || continue
                ( run_date_range "$from_date" "$to_date" ) > "$output_file" 2>&1
                gui_show_file "Lines from $from_date to $to_date" "$output_file"
                ;;
            "Schedule daily report (cron)")
                ( run_cron_add ) > "$output_file" 2>&1
                gui_show_file "Schedule report" "$output_file"
                ;;
            "Remove scheduled report (cron)")
                ( run_cron_remove ) > "$output_file" 2>&1
                gui_show_file "Remove schedule" "$output_file"
                ;;
            "Show cron status")
                ( run_cron_status ) > "$output_file" 2>&1
                gui_show_file "Cron status" "$output_file"
                ;;
        esac
    done

    rm -f "$output_file"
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
    --cron-add)
        run_cron_add
        ;;
    --cron-remove)
        run_cron_remove
        ;;
    --cron-status)
        run_cron_status
        ;;
    --tui)
        run_tui
        ;;
    --gui)
        run_gui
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
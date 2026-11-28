#!/bin/bash

LOG_FILE=/var/log/auth.log
FAILED_PASSWORD_PATTERN='unix_chkpwd\[[0-9]+\]: password check failed'

check_root() {
	local CURRENT_UID=$(id -u)
	if [ "$CURRENT_UID" -ne 0 ]
	then 
		echo "Error: This tool must be run with root privileges. Please run it with sudo: sudo $0"
		exit 1
	fi
}

check_file_exists() {
	if [ ! -f "$LOG_FILE" ]
	then 
		echo "Error: Log file not found: $LOG_FILE"
		echo "If rsyslog is not installed, install it with: sudo apt install rsyslog"
		echo "If rsyslog is installed, make sure it is running: systemctl status rsyslog"
		exit 1
	fi
}

check_file_not_empty() {
	if [ ! -s "$LOG_FILE" ]
	then
		echo "Error: Log file is empty: $LOG_FILE"
		echo "rsyslog may not be running. Check it with: systemctl status rsyslog"
		exit 1
	fi
}

count_failed_password_attempts() {
	local failed_count=$(grep -aE "$FAILED_PASSWORD_PATTERN" "$LOG_FILE" | wc -l)
	echo "Failed password attempts: $failed_count"
}

count_failed_attempts_by_user() {
	echo "Failed password attempts by user: "
	grep -aE "$FAILED_PASSWORD_PATTERN" "$LOG_FILE" | awk '{print $NF}' | tr -d '()' | sort | uniq -c
}

check_root
check_file_exists
check_file_not_empty
count_failed_password_attempts
count_failed_attempts_by_user


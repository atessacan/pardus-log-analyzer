#!/bin/bash

CURRENT_UID=$(id -u)
LOG_FILE=/var/log/auth.log

if [ "$CURRENT_UID" -ne 0 ]
then 
	echo "Error: This tool must be run with root privileges. Please run it with sudo: sudo $0"
	exit 1
fi

if [ ! -f "$LOG_FILE" ]
then 
	echo "Error: Log file not found: $LOG_FILE"
	echo "If rsyslog is not installed, install it with: sudo apt install rsyslog"
	echo "If rsyslog is installed, make sure it is running: systemctl status rsyslog"
	exit 1
fi

if [ ! -s "$LOG_FILE" ]
then
	echo "Error: Log file is empty: $LOG_FILE"
	echo "rsyslog may not be running. Check it with: systemctl status rsyslog"
	exit 1
fi

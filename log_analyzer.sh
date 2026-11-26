#!/bin/bash

CURRENT_UID=$(id -u)

if [ "$CURRENT_UID" -ne 0 ]
then 
	echo "Error: This tool must be run with root privileges. Please run it with sudo: sudo $0"
	exit 1
fi

# pardus-log-analyzer

This is a Bash script that reads `/var/log/auth.log` on Pardus and tells you who failed to log in, from where, and how many times. I wrote it as my term project for BLM0365 Linux Araçları ve Kabuk Programlama (topic 3.2, log analysis and reporting).

You can use it from the command line, from a menu in the terminal (whiptail) or from a window on the desktop (Zenity). The menus don't have their own logic. They call the same functions as the command line options, so a report looks the same whichever way you create it.

Demo video: https://youtu.be/IW_a3KqogMk

## What the report shows

The report starts with the total number of failed password attempts and splits it into local ones (sudo or login on the machine) and remote ones (SSH). Then it lists failed attempts per user, failed SSH attempts per IP, successful SSH logins per IP and users who tried sudo without permission.

Each IP gets a color label:

| Label | When |
|---|---|
| [GREEN] | The IP is in the trusted list |
| [YELLOW] | Failed attempts from an unknown IP, fewer than the threshold |
| [RED] | Failed attempts that reach the threshold, or a successful login from an unknown IP |

A successful login is marked red when the IP is unknown, because one correct password from a stranger is worse than a hundred wrong ones.

Apart from the report, the tool can search the log for a word, show the lines between two dates and schedule the report to run every day with cron. Everything it does is written to `logs/analyzer.log` with the date and time.

## Requirements

I tested it on Pardus 25 XFCE. It needs these packages:

| Package | Why |
|---|---|
| rsyslog | Pardus uses journald by default, so auth.log does not exist without it |
| whiptail | Terminal menu |
| zenity | Desktop menu |
| cron | Daily report |
| openssh-server | Not required, I only used it to create SSH log lines for testing |

## Installation

```bash
sudo apt update
sudo apt install rsyslog whiptail zenity cron
git clone https://github.com/atessacan/pardus-log-analyzer.git
cd pardus-log-analyzer
chmod +x log_analyzer.sh
```

If you just installed rsyslog, auth.log appears after the next login or sudo command.

## Settings

The settings are in `config.conf`:

```bash
LOG_FILE=/var/log/auth.log
HIGH_THRESHOLD=10
TRUSTED_IPS=("127.0.0.1" "::1")
CRON_SCHEDULE="0 8 * * *"
```

`HIGH_THRESHOLD` is how many failed attempts make an IP red. `CRON_SCHEDULE` is in normal cron format, and the default means every day at 08:00. If you delete config.conf, the script still works with the same values written inside it.

Changing `LOG_FILE` is useful after logrotate. Once a week or so the system moves the old records to `auth.log.1` and starts a new, almost empty auth.log. If you want to analyze the old records, point `LOG_FILE` to that file.

## Usage

auth.log can only be read by root, so the tool has to run with sudo.

```bash
sudo ./log_analyzer.sh --report                            # create today's report
sudo ./log_analyzer.sh --search Accepted                   # lines that contain a word
sudo ./log_analyzer.sh --date-range 2026-12-01 2026-12-20  # lines between two dates
sudo ./log_analyzer.sh --cron-add                          # run the report every day
sudo ./log_analyzer.sh --cron-status                       # is it scheduled?
sudo ./log_analyzer.sh --cron-remove                       # stop the daily report
sudo ./log_analyzer.sh --tui                               # terminal menu
sudo -E ./log_analyzer.sh --gui                            # desktop menu
./log_analyzer.sh --help
```

Reports are saved as `reports/report_YYYY-MM-DD.txt`.

The desktop menu needs `sudo -E` instead of plain `sudo`. Plain sudo clears the environment, including the information about the desktop session, and then Zenity has nowhere to open its window.

When cron runs the report, there is nobody looking at the screen. Its normal output is added to `logs/cron.log` and its errors to `logs/cron_error.log`, so you can check them later.

## Screenshots

Report from the command line:

![CLI report](screenshots/cli-report.png)

Terminal menu and the report inside it:

![TUI menu](screenshots/tui-menu.png)

![TUI report](screenshots/tui-report.png)

Desktop menu and the report inside it:

![GUI menu](screenshots/gui-menu.png)

![GUI report](screenshots/gui-report.png)

## When something goes wrong

If you run it without sudo, it stops and prints the command with sudo. If whiptail, zenity or crontab is missing, it tells you which `apt install` command to run. A missing or empty auth.log gets a message about rsyslog.

Wrong input is rejected too: a date that is not YYYY-MM-DD, a start date that comes after the end date, an empty search word and an option the script doesn't know. Error messages go to stderr and are also written to `logs/analyzer.log`.

## Where each requirement is

| Requirement | File | Line |
|---|---|---|
| CLI with parameters | log_analyzer.sh | 501 |
| TUI (whiptail) | log_analyzer.sh | 356, 365 |
| GUI (Zenity) | log_analyzer.sh | 431, 444 |
| Same functions in every mode | log_analyzer.sh | 219, 229, 244, 280, 301, 321, called at 377, 456, 501 |
| Cron add and remove | log_analyzer.sh | 270, 280, 301, 321 |
| Log with date, `>>` and `2>>` | log_analyzer.sh | 28-29, 33, 271 |
| At least 3 functions | log_analyzer.sh | 28, 33, 54, 86, 95, 106, 113, 122, 201 and more |
| if | log_analyzer.sh | 87, 98 |
| case | log_analyzer.sh | 377, 456, 501 |
| Loop | log_analyzer.sh | 125 (for), 158, 178, 194 (while read) |
| Array | log_analyzer.sh, config.conf | log_analyzer.sh 7 and 125, config.conf 11 |
| Pipe with 3 or more commands | log_analyzer.sh | 150, 157, 177, 193 |
| Regex with grep and awk | log_analyzer.sh | 10-14, 87, 150, 157, 177, 193 |
| Config file | config.conf, log_analyzer.sh | log_analyzer.sh 44 |
| Root check | log_analyzer.sh | 54-55 |
| Missing dependency check | log_analyzer.sh | 95-98 |
| Wrong input check | log_analyzer.sh | 86-89, 244, 501 |

## Notes

`reports/` and `logs/` are in `.gitignore`. The reports have real usernames and IP addresses from my machine, and I didn't want to put them on GitHub.

There is one thing the tool can't count. If you press Enter at the sudo password prompt without typing anything, Pardus doesn't write a "password check failed" line, so that attempt never reaches auth.log.
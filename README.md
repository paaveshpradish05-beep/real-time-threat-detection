# Real-Time Threat Detection System

![Dashboard](screenshots/dashboard.png)
![Alerts](screenshots/dashboard1.png)
![telegram alert](<screenshots/telegram screenshot.png>)

A Python tool that reads SSH login logs in real time, detects brute-force attacks and suspicious IP addresses, raises severity-rated alerts, and shows them on a live web dashboard.

## Features
- Collects authentication logs and follows them live
- Monitors successful and failed logins
- Detects repeated failed logins using a 60-second sliding window
- Flags suspicious IPs (brute force, username guessing, known-bad blocklist)
- Generates alerts with critical, high and medium severity
- Live dashboard that refreshes every 2 seconds
- Stores alerts in SQLite, so history survives restarts
- Sends Telegram notifications for critical and high-severity alerts

## Detection rules
| Rule | Trigger | Severity |
|---|---|---|
| Brute force | 5+ failed logins from one IP in 60s | High |
| Username guessing | 5+ different usernames from one IP in 60s | Medium |
| Blocklisted IP | IP is in the known-bad list | Critical |

## Tech stack
Python, Flask, SQLite, regular expressions, HTML/CSS/JavaScript

## How to run
```
pip install -r requirements.txt
python generate_logs.py    # terminal 1: simulated login traffic
python app.py              # terminal 2: detector + dashboard
```
Then open http://localhost:5000

## Using a real Linux server
```
LOG_FILE=/var/log/auth.log python app.py
```
## Running on a Linux server
Tested on a live Linux server, where the detector monitors real SSH login attempts from the `/var/log/auth.log` file. No simulator is needed in this mode.

**Setup**
```
git clone https://github.com/paaveshpradish05-beep/real-time-threat-detection
cd real-time-threat-detection
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
sudo usermod -aG adm $USER      # allows reading the log (log out and in once)
```

**Run**
```
LOG_FILE=/var/log/auth.log python app.py
```

**View the dashboard securely**
The dashboard listens on localhost only and has no login, so access it through an SSH tunnel from your own computer instead of opening the port:
```
ssh -L 5000:localhost:5000 youruser@SERVER-IP
```
Then open http://localhost:5000

**Notes**
- Handles both password-based and key-only SSH log formats, including IPv6 addresses.
- Known-bad IPs are loaded from `blocklist.txt` (one address per line).
- Countries are looked up for public IPs; internal addresses
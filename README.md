# Real-Time Threat Detection System

![Dashboard](screenshots/dashboard.png)
![Alerts](screenshots/dashboard1.png)

A Python tool that reads SSH login logs in real time, detects brute-force attacks and suspicious IP addresses, raises severity-rated alerts, and shows them on a live web dashboard.

## Features
- Collects authentication logs and follows them live
- Monitors successful and failed logins
- Detects repeated failed logins using a 60-second sliding window
- Flags suspicious IPs (brute force, username guessing, known-bad blocklist)
- Generates alerts with critical, high and medium severity
- Live dashboard that refreshes every 2 seconds
- Stores alerts in SQLite, so history survives restarts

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
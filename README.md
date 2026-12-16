# Real-Time Threat Detection System

![Dashboard](screenshots/dashboard.png)
![Alerts](screenshots/dashboard1.png)

Reads SSH login logs live, detects brute-force attacks and suspicious IPs, raises alerts, and shows them on a web dashboard.

What it does: one sentence, for example "Detects brute-force attacks from SSH login logs in real time and shows alerts on a live dashboard."
Detection rules: the three rules (5 failed logins in 60 seconds, 5 different usernames in 60 seconds, blocklisted IP).
Tech stack: Python, Flask, SQLite, regex.
How to run it: the commands from our steps (pip install -r requirements.txt, python generate_logs.py, python app.py).

## Run
    pip install -r requirements.txt
    python generate_logs.py     # terminal 1: simulated login traffic
    python app.py               # terminal 2: detector + dashboard
    # open http://localhost:5000

## Real server (Linux)
    LOG_FILE=/var/log/auth.log python app.py   # may need sudo

## Detection rules
| Rule | Trigger | Severity |
|---|---|---|
| Brute force | 5+ failed logins from one IP in 60s | High |
| Username guessing | 4+ different usernames from one IP | Medium |
| Blocklisted IP | IP is in the known-bad list | Critical |

# Real-Time Threat Detection System

![Dashboard](screenshots/dashboard.png)
![Alerts](screenshots/dashboard1.png)

Reads SSH login logs live, detects brute-force attacks and suspicious IPs, raises alerts, and shows them on a web dashboard.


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

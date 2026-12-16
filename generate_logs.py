"""Simulates a Linux auth.log so you can test without a real server.
Run in a separate terminal: python generate_logs.py"""
import random, time
from datetime import datetime

LOG = "auth.log"
USERS = ["alice", "bob", "carol", "dave"]
GOOD_IPS = ["192.168.1.10", "192.168.1.22", "10.0.0.5"]
ATTACKERS = ["203.0.113.45", "198.51.100.77", "185.220.101.9"]

def line(msg):
    ts = datetime.now().strftime("%b %d %H:%M:%S")
    return f"{ts} server sshd[{random.randint(1000,9999)}]: {msg}\n"

with open(LOG, "a") as f:
    while True:
        r = random.random()
        if r < 0.55:      # normal login
            msg = f"Accepted password for {random.choice(USERS)} from {random.choice(GOOD_IPS)} port 5{random.randint(1000,9999)} ssh2"
            f.write(line(msg))
        elif r < 0.65:    # user typo
            msg = f"Failed password for {random.choice(USERS)} from {random.choice(GOOD_IPS)} port 5{random.randint(1000,9999)} ssh2"
            f.write(line(msg))
        else:             # brute-force burst
            ip = random.choice(ATTACKERS)
            for _ in range(random.randint(5, 9)):
                user = random.choice(["root", "admin", "test", "oracle"] + USERS)
                kind = "invalid user " if user in ("admin", "test", "oracle") else ""
                f.write(line(f"Failed password for {kind}{user} from {ip} port {random.randint(30000,60000)} ssh2"))
                f.flush(); time.sleep(0.2)
        f.flush()
        time.sleep(random.uniform(1, 3))

# SecuriBank

SecuriBank is a cybersecurity SOC analyst training lab built with Python and Flask. It runs two local web apps side by side and stores all state in JSON files only.
#Running
python run.py

## Install

```bash
pip install flask
```

## Run

```bash
python run.py
```

Bank URL: http://localhost:5000

SOC URL: http://localhost:5001

## Training Scenarios

Use the bank app to practice detection and response against common web attack patterns such as SQL injection, XSS, IDOR, directory traversal, brute force, and privilege escalation attempts. Every request is logged to the SOC event feed so you can watch activity appear in real time.

Try:
- Repeated bad logins to trigger brute force telemetry.
- Supplying suspicious input in transfer notes to see reflected XSS behavior.
- Opening the dashboard with a different `account_id` to simulate IDOR.
- Visiting `/files?path=/etc/hostname` to view traversal logging.
- Enabling the WAF or honeypot from the SOC dashboard and repeating attacks.

## Reset

To reset the training lab back to a clean state, visit:

http://localhost:5001/reset

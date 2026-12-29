# Houghton Security Toolkit

Nine small Python tools for detecting and investigating attacks, built by Dyllon Houghton. They use only the Python standard library, and most alerts are mapped to MITRE ATT&CK.

![Mini SIEM showing seven open alerts, including two critical ones, from the sample logs](screenshots/siem-alerts.png)

![Main menu of the Houghton Security Toolkit, listing its nine tools](screenshots/menu.png)

## Example

The mini SIEM reads SSH and web server logs, then links alerts from the same attacker. This is part of its output on the included sample logs:

```
#7 [CRITICAL] Attack on multiple systems  MITRE ATT&CK: several
   2026-12-26 09:05:00 UTC  from 203.0.113.45
   Password spraying, SSH brute force, Web attack attempt, Web scanning

#3 [CRITICAL] Login after brute force  MITRE ATT&CK: T1078
   2026-12-26 10:03:01 UTC  from 198.51.100.7
   Logged in as deploy after 11 failures
```

All sample logs, emails and network traffic in this repo are made up.

## Tools

| Tool | What it does |
| --- | --- |
| `toolkit.py` | Main menu that opens every other tool |
| `port_scanner.py` | Finds open TCP ports on a host |
| `password_checker.py` | Rates a password's strength and suggests improvements |
| `log_analyzer.py` | Finds brute force login attempts in a Linux auth.log file |
| `phishing_analyzer.py` | Checks a saved `.eml` email for signs of phishing |
| `siem.py` | Collects logs from the `logs` folder, detects attacks and tracks alerts |
| `ioc_extractor.py` | Pulls IPs, domains, links, emails and hashes out of a file |
| `hash_lookup.py` | Checks a file or hash against your own list and VirusTotal |
| `network_analyzer.py` | Finds suspicious traffic in a Wireshark capture file |
| `edr.py` | Watches programs on a Windows PC and flags suspicious ones |

## How to run

You need Python 3.11 or newer. There is nothing else to install. `edr.py` only works on Windows.

```
python toolkit.py
```

This opens the main menu. You can also run any tool on its own:

```
python port_scanner.py
python password_checker.py
python log_analyzer.py
python phishing_analyzer.py
python siem.py
python ioc_extractor.py
python hash_lookup.py
python network_analyzer.py
python edr.py
```

To use VirusTotal in `hash_lookup.py`, set your API key in the `VT_API_KEY` environment variable.

Only scan computers you own or have permission to test.

## Tests

```
python -m unittest discover -s tests -v
```

GitHub also runs these tests on Windows and Linux after every push.

## Limits

This is a learning project, not a replacement for a real SIEM or EDR. The rules use fixed limits, so a slow attack can stay under them, and the EDR checks for new programs every few seconds, so it can miss ones that close quickly. The SIEM converts times to UTC, but older SSH logs don't record a time zone, so it assumes those are already in UTC.

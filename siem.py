import re
import sqlite3
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import unquote_plus

from branding import banner, GREEN, YELLOW, RED, DIM, RESET
from log_analyzer import LOGIN_LINE, parse_time
from phishing_analyzer import clean

FOLDER = Path(__file__).parent
LOG_FOLDER = FOLDER / "logs"
DATABASE = FOLDER / "siem.db"

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM")
COLORS = {"CRITICAL": RED, "HIGH": RED, "MEDIUM": YELLOW}

# ---------- 1. Collect: turn each log line into the same kind of event ----------

# matches Apache and Nginx access logs, for example:
# 203.0.113.45 - - [26/Dec/2026:09:05:00 +0000] "GET /admin HTTP/1.1" 404 153 "-" "curl/8.0"
WEB_LINE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] '
    r'"(?P<request>(?:[^"\\]|\\.)*)" (?P<status>\d{3})'
)
WEB_ATTACK = re.compile(r"union\s+(all\s+)?select|'\s*or\s+'?\d|\.\./|/etc/passwd|<script", re.I)

def parse_line(line):
    """Return (event, how many times it happened), or None if the format is unknown."""
    match = LOGIN_LINE.search(line)
    if match:
        kind = "login_ok" if match["result"] == "Accepted" else "login_failed"
        event = (parse_time(match["time"]), "ssh", kind, match["ip"], match["user"],
                 f"SSH {kind.replace('_', ' ')} for {match['user']}")
        return event, int(match["count"] or 1)

    match = WEB_LINE.search(line)
    if match:
        request = unquote_plus(unquote_plus(match["request"]))
        if WEB_ATTACK.search(request):
            kind = "web_attack"
        elif match["status"] == "404":
            kind = "web_not_found"
        else:
            kind = "web_request"
        time = datetime.strptime(match["time"], "%d/%b/%Y:%H:%M:%S %z")
        user = "" if match["user"] == "-" else match["user"]
        return (time, "web", kind, match["ip"], user, f"{request} -> {match['status']}"), 1
    return None

def to_utc(time):
    """Convert a time to UTC, so logs from different time zones line up."""
    if time.tzinfo is None:  # older SSH logs don't record a time zone, so assume UTC
        return time
    return time.astimezone(timezone.utc).replace(tzinfo=None)

def open_database():
    db = sqlite3.connect(DATABASE)
    db.row_factory = sqlite3.Row
    db.executescript("""
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY, time TEXT, source TEXT, kind TEXT, ip TEXT,
            user TEXT, detail TEXT, raw TEXT, copy INTEGER, UNIQUE (raw, copy));
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY, rule TEXT, severity TEXT, technique TEXT, ip TEXT,
            start TEXT, summary TEXT, status TEXT DEFAULT 'open', note TEXT DEFAULT '',
            UNIQUE (rule, ip, start));
    """)
    return db

def import_logs(db):
    """Read every file in the logs folder. Lines already imported are skipped."""
    LOG_FOLDER.mkdir(exist_ok=True)
    added = unknown = 0
    for path in sorted(p for p in LOG_FOLDER.iterdir() if p.is_file()):
        seen = Counter()  # numbers identical lines, so real repeats are all kept
        with open(path, encoding="utf-8", errors="replace") as log:
            for line in filter(None, map(str.strip, log)):
                try:
                    parsed = parse_line(line)
                except ValueError:  # the line matched but its date is broken
                    parsed = None
                if not parsed:
                    unknown += 1
                    continue
                (time, *fields), count = parsed
                time = to_utc(time).replace(microsecond=0).isoformat(" ")
                for _ in range(count):
                    seen[line] += 1
                    added += db.execute(
                        "INSERT OR IGNORE INTO events (time, source, kind, ip, user, detail, raw, copy)"
                        " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (time, *fields, line, seen[line])).rowcount
    db.commit()
    print(f"Imported {added} new events ({unknown} lines in a format I don't know)")

# ---------- 2. Detect: each rule returns a list of alerts ----------

def when(event):
    return datetime.fromisoformat(event["time"])

def find_bursts(events, limit, minutes):
    """Find times when one IP caused at least `limit` events within `minutes`.

    Returns (events in the burst, time the limit was reached) for each one.
    """
    window = timedelta(minutes=minutes)
    by_ip = defaultdict(list)
    for event in events:
        by_ip[event["ip"]].append(event)

    bursts = []
    for ip_events in by_ip.values():
        groups = [[ip_events[0]]]
        for event in ip_events[1:]:
            if when(event) - when(groups[-1][-1]) > window:
                groups.append([])  # it went quiet, so this is a new burst
            groups[-1].append(event)
        for group in groups:
            for first, last in zip(group, group[limit - 1:]):
                if when(last) - when(first) <= window:
                    bursts.append((group, when(last)))
                    break
    return bursts

def make_alert(rule, severity, technique, event, summary):
    return {"rule": rule, "severity": severity, "technique": technique,
            "ip": event["ip"], "start": event["time"], "summary": summary}

def rule_brute_force(events):
    alerts = []
    failed = [e for e in events if e["kind"] == "login_failed"]
    for burst, reached in find_bursts(failed, limit=10, minutes=5):
        alerts.append(make_alert("SSH brute force", "HIGH", "T1110", burst[0],
                                 f"{len(burst)} failed logins"))
        # did the same IP get in during the next 24 hours?
        for e in events:
            if (e["kind"] == "login_ok" and e["ip"] == burst[0]["ip"]
                    and reached <= when(e) <= when(burst[-1]) + timedelta(hours=24)):
                alerts.append(make_alert("Login after brute force", "CRITICAL", "T1078", e,
                                         f"Logged in as {e['user']} after {len(burst)} failures"))
                break
    return alerts

def rule_password_spray(events):
    alerts = []
    failed = [e for e in events if e["kind"] == "login_failed"]
    for burst, _ in find_bursts(failed, limit=5, minutes=5):
        users = {e["user"] for e in burst}
        if len(users) >= 5:
            alerts.append(make_alert("Password spraying", "HIGH", "T1110.003", burst[0],
                                     f"Tried {len(users)} different usernames"))
    return alerts

def rule_web_scan(events):
    missing = [e for e in events if e["kind"] == "web_not_found"]
    return [make_alert("Web scanning", "MEDIUM", "T1595", burst[0],
                       f"Asked for {len(burst)} pages that don't exist")
            for burst, _ in find_bursts(missing, limit=10, minutes=5)]

def rule_web_attack(events):
    attacks = [e for e in events if e["kind"] == "web_attack"]
    return [make_alert("Web attack attempt", "HIGH", "T1190", burst[0],
                       f"{len(burst)} attack request(s), first: {burst[0]['detail']}")
            for burst, _ in find_bursts(attacks, limit=1, minutes=5)]

# to add your own rule, write a function like the ones above and list it here
SSH_RULES = [rule_brute_force, rule_password_spray]
WEB_RULES = [rule_web_scan, rule_web_attack]

def rule_correlation(ssh_alerts, web_alerts):
    """Link alerts together: the same IP attacking both SSH and the website."""
    alerts = []
    for ip in {a["ip"] for a in ssh_alerts} & {a["ip"] for a in web_alerts}:
        related = [a for a in ssh_alerts + web_alerts if a["ip"] == ip]
        first = min(related, key=lambda a: a["start"])
        rules = sorted({a["rule"] for a in related})
        alerts.append({**first, "rule": "Attack on multiple systems", "severity": "CRITICAL",
                       "technique": "several", "summary": ", ".join(rules)})
    return alerts

def run_rules(db):
    events = db.execute("SELECT * FROM events ORDER BY time, id").fetchall()
    ssh_alerts = [a for rule in SSH_RULES for a in rule(events)]
    web_alerts = [a for rule in WEB_RULES for a in rule(events)]
    for alert in ssh_alerts + web_alerts + rule_correlation(ssh_alerts, web_alerts):
        # an alert that already exists keeps its status and note
        db.execute("INSERT INTO alerts (rule, severity, technique, ip, start, summary)"
                   " VALUES (:rule, :severity, :technique, :ip, :start, :summary)"
                   " ON CONFLICT (rule, ip, start) DO UPDATE SET summary = excluded.summary", alert)
    db.commit()

# ---------- 3. Investigate: the menu ----------

def show_dashboard(db):
    counts = dict(db.execute("SELECT severity, COUNT(*) FROM alerts WHERE status = 'open' GROUP BY severity"))
    total = db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    print(f"\nEvents stored: {total}")
    print("Open alerts:   " + ", ".join(f"{COLORS[s]}{counts.get(s, 0)} {s}{RESET}" for s in SEVERITIES))
    print("Busiest IPs:")
    for ip, count in db.execute("SELECT ip, COUNT(*) AS n FROM events GROUP BY ip ORDER BY n DESC, ip LIMIT 5"):
        print(f"  {clean(ip):<18} {count} events")

def show_alerts(db):
    alerts = db.execute("SELECT * FROM alerts WHERE status = 'open' ORDER BY start, id").fetchall()
    if not alerts:
        print(f"\n{GREEN}No open alerts.{RESET}")
    for a in sorted(alerts, key=lambda a: SEVERITIES.index(a["severity"])):
        print(f"\n{COLORS[a['severity']]}#{a['id']} [{a['severity']}] {a['rule']}{RESET}"
              f"  {DIM}MITRE ATT&CK: {a['technique']}{RESET}")
        print(f"   {a['start']} UTC  from {clean(a['ip'])}")
        print(f"   {clean(a['summary'])}")

def search(db):
    word = input("IP, username or text to search for: ").strip()
    if not word:
        return
    events = db.execute("SELECT * FROM events WHERE ip = ? OR user = ? OR instr(lower(detail), lower(?))"
                        " ORDER BY time, id", (word, word, word)).fetchall()
    print(f"\n{len(events)} events found (times in UTC)" + (", showing the last 50" if len(events) > 50 else ""))
    for e in events[-50:]:
        color = {"login_failed": YELLOW, "web_attack": RED, "login_ok": GREEN}.get(e["kind"], "")
        print(f"  {e['time']}  {clean(e['ip']):<16} {color}{clean(e['detail'])}{RESET}")

def close_alert(db):
    number = input("Alert number to close: ").strip().lstrip("#")
    alert = db.execute("SELECT * FROM alerts WHERE id = ? AND status = 'open'", (number,)).fetchone()
    if not alert:
        print(f"{YELLOW}There is no open alert with that number.{RESET}")
        return
    answer = input(f"Was '{alert['rule']}' a real attack? (y/n): ").strip().lower()
    if answer not in ("y", "n"):
        print(f"{YELLOW}Not closed. Please answer y or n.{RESET}")
        return
    status = "true positive" if answer == "y" else "false positive"
    note = input("What did you find? ").strip()
    db.execute("UPDATE alerts SET status = ?, note = ? WHERE id = ?", (status, note, alert["id"]))
    db.commit()
    print(f"{GREEN}Alert #{alert['id']} closed as a {status}.{RESET}")

def show_closed(db):
    alerts = db.execute("SELECT * FROM alerts WHERE status != 'open' ORDER BY id").fetchall()
    print(f"\n{len(alerts)} closed alerts")
    for a in alerts:
        print(f"  #{a['id']} {a['rule']} from {clean(a['ip'])}: {a['status']}. {clean(a['note'])}")

def refresh(db):
    import_logs(db)
    run_rules(db)
    show_dashboard(db)

MENU = {
    "1": ("Show open alerts", show_alerts),
    "2": ("Search events", search),
    "3": ("Close an alert", close_alert),
    "4": ("Show closed alerts", show_closed),
    "5": ("Check for new logs", refresh),
}

def main():
    banner("Mini SIEM")
    db = open_database()
    try:
        refresh(db)
        while True:
            print()
            for key, (label, _) in MENU.items():
                print(f"  {key}. {label}")
            choice = input("  q. Quit\n> ").strip().lower()
            if choice == "q":
                break
            if choice in MENU:
                MENU[choice][1](db)
            else:
                print(f"{YELLOW}Please pick a number from the menu.{RESET}")
    except (EOFError, KeyboardInterrupt):
        print()
    finally:
        db.close()

if __name__ == "__main__":
    main()

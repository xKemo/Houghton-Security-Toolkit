import re
from collections import defaultdict
from datetime import datetime, timedelta

from branding import banner, GREEN, YELLOW, RED, RESET

# flag an IP that fails this many logins within this many minutes
MAX_FAILURES = 10
WINDOW_MINUTES = 5

# matches SSH login lines from a Linux auth.log file, for example:
# Dec 26 09:14:02 web01 sshd[2101]: Failed password for root from 203.0.113.45 port 50122 ssh2
LOGIN_LINE = re.compile(
    r"^(?P<time>\w{3}\s+\d+ \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) \S+ sshd\S*: "
    r"(?:message repeated (?P<count>\d+) times: \[ )?"
    r"(?P<result>Failed|Accepted) \S+ for (?:invalid user )?(?P<user>.*) "
    r"from (?P<ip>\S+) port \d+"
)

def parse_time(text):
    if text[0].isdigit():
        return datetime.fromisoformat(text)
    # this older format has no year, so use the current one, or last year if that
    # would put the login in the future (December logs read in January)
    now = datetime.now()
    time = datetime.strptime(f"{now.year} {text}", "%Y %b %d %H:%M:%S")
    return time.replace(year=now.year - 1) if time > now + timedelta(days=1) else time

def read_logins(path):
    """Return every SSH login attempt in the file as (time, success, user, ip)."""
    logins = []
    with open(path, encoding="utf-8", errors="replace") as log:
        for line in log:
            match = LOGIN_LINE.search(line)
            if match:
                login = (parse_time(match["time"]), match["result"] == "Accepted",
                         match["user"], match["ip"])
                logins.extend([login] * int(match["count"] or 1))
    return logins

def find_brute_force(logins):
    """Return {ip: details} for each IP that reaches the failure limit."""
    window = timedelta(minutes=WINDOW_MINUTES)
    recent = defaultdict(list)   # failure times still inside the window
    failures = defaultdict(int)  # all failures per IP
    users = defaultdict(set)     # usernames each IP failed to log in as
    alerts = {}

    for time, success, user, ip in logins:
        if success:
            # a login that works after a brute force may be a break-in
            if ip in alerts:
                alerts[ip]["break_ins"].append((time, user))
            continue

        failures[ip] += 1
        users[ip].add(user)
        recent[ip] = [t for t in recent[ip] if time - t <= window] + [time]
        if len(recent[ip]) >= MAX_FAILURES and ip not in alerts:
            alerts[ip] = {"first_seen": recent[ip][0], "break_ins": []}

    for ip, alert in alerts.items():
        alert["failures"] = failures[ip]
        alert["users"] = sorted(users[ip])
    return alerts

def main():
    banner("Log Analyzer")
    path = input("Enter log file path (press Enter for sample_auth.log): ").strip().strip('"')
    try:
        logins = read_logins(path or "sample_auth.log")
    except OSError as error:
        print(f"{RED}Could not open that file: {error}{RESET}")
        return

    if not logins:
        print(f"{YELLOW}No SSH logins found. Is this a Linux auth.log file?{RESET}")
        return

    failed = sum(1 for login in logins if not login[1])
    print(f"\nLogins checked: {len(logins)} ({failed} failed)")
    print(f"Alert rule: {MAX_FAILURES} failures from one IP within {WINDOW_MINUTES} minutes\n")

    alerts = find_brute_force(logins)
    if not alerts:
        print(f"{GREEN}No brute force attempts found.{RESET}")
        return

    for ip, alert in alerts.items():
        print(f"{RED}[ALERT] Brute force from {ip} (MITRE ATT&CK T1110){RESET}")
        print(f"  Started:         {alert['first_seen']:%b %d %H:%M:%S}")
        print(f"  Failed logins:   {alert['failures']}")
        print(f"  Usernames tried: {', '.join(alert['users'])}")
        for time, user in alert["break_ins"]:
            print(f"{RED}  POSSIBLE BREAK-IN: logged in as {user} at {time:%b %d %H:%M:%S}{RESET}")
        print()

if __name__ == "__main__":
    main()

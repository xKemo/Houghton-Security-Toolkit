import base64
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

from branding import banner, GREEN, YELLOW, RED, DIM, RESET
from hash_lookup import hash_file, load_local_list
from phishing_analyzer import clean

BASELINE = Path(__file__).parent / "edr_baseline.json"
WATCH_SECONDS = 3
COLORS = {"HIGH": RED, "MEDIUM": YELLOW}

OFFICE_APPS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "acrobat.exe", "acrord32.exe"}
SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
          "rundll32.exe", "regsvr32.exe"}
RISKY_FOLDERS = ("\\appdata\\local\\temp\\", "\\downloads\\", "\\users\\public\\", "\\windows\\temp\\")

WINDOWS = os.environ.get("SystemRoot", r"C:\Windows").lower()
SYSTEM_FOLDERS = (WINDOWS + "\\system32", WINDOWS + "\\syswow64")
# Windows programs that malware likes to copy the name of, and where the real ones live
REAL_FOLDERS = {name: SYSTEM_FOLDERS for name in
                ("svchost.exe", "lsass.exe", "services.exe", "winlogon.exe", "csrss.exe",
                 "smss.exe", "wininit.exe")}
REAL_FOLDERS["explorer.exe"] = (WINDOWS, WINDOWS + "\\syswow64")

# stopping any of these can crash Windows
NEVER_STOP = set(REAL_FOLDERS) | {"system", "registry", "system idle process", "memory compression",
                                  "secure system", "dwm.exe", "msmpeng.exe"}

ENCODED = re.compile(r"\s[-/]e[a-z]*\s+[\"']?([a-z0-9+/=]{20,})", re.I)
# built-in Windows tools being used the way attackers use them:
# (program, what to look for in its command line, MITRE technique, message)
BAD_COMMANDS = [
    ("certutil.exe", r"-urlcache", "T1105", "certutil used to download a file"),
    ("bitsadmin.exe", r"/transfer", "T1197", "bitsadmin used to download a file"),
    ("mshta.exe", r"(https?|javascript|vbscript):", "T1218.005", "mshta running a script"),
    ("regsvr32.exe", r"/i:https?:", "T1218.010", "regsvr32 loading code from the internet"),
    ("rundll32.exe", r"javascript:", "T1218.011", "rundll32 running a script"),
    ("powershell.exe", r"download(string|file)", "T1059.001", "PowerShell downloading code"),
    ("pwsh.exe", r"download(string|file)", "T1059.001", "PowerShell downloading code"),
    ("vssadmin.exe", r"delete\s+shadows", "T1490", "deleting backups, as ransomware does"),
]

# ---------- 1. Collect ----------

def powershell(command):
    """Run a PowerShell command and return its JSON output as a list."""
    command = "[Console]::OutputEncoding = [Text.Encoding]::UTF8; " + command
    result = subprocess.run(["powershell", "-NoProfile", "-Command", command],
                            capture_output=True, encoding="utf-8", errors="replace", timeout=60)
    data = json.loads(result.stdout) if result.stdout.strip() else []
    return data if isinstance(data, list) else [data]

def get_processes():
    """Return {process ID: details} for every running program."""
    rows = powershell(
        "Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, ExecutablePath,"
        " CommandLine, @{n='Created'; e={if ($_.CreationDate) {$_.CreationDate.ToString('o')}}}"
        " | ConvertTo-Json -Compress")
    if not rows:
        raise OSError("Windows did not return a list of programs")
    processes = {}
    for row in rows:
        if row["ParentProcessId"] == os.getpid():
            continue  # the PowerShell that this tool just started
        processes[row["ProcessId"]] = {
            "id": row["ProcessId"], "parent": row["ParentProcessId"], "name": row["Name"] or "",
            "path": row["ExecutablePath"] or "", "command": row["CommandLine"] or "",
            "created": row["Created"] or ""}
    return processes

def get_parent(process, processes):
    """Return the program that started this one, or None if it has closed."""
    parent = processes.get(process["parent"])
    # Windows reuses IDs, so a "parent" that started later is a different program
    if parent and parent is not process and parent["created"] <= process["created"]:
        return parent
    return None

def get_startup_programs():
    """Return {where: command} for programs that start when you log in."""
    import winreg
    run = r"Software\Microsoft\Windows\CurrentVersion\Run"
    places = [("HKCU", winreg.HKEY_CURRENT_USER, run),
              ("HKCU", winreg.HKEY_CURRENT_USER, run + "Once"),
              ("HKLM", winreg.HKEY_LOCAL_MACHINE, run),
              ("HKLM", winreg.HKEY_LOCAL_MACHINE, run + "Once"),
              ("HKLM", winreg.HKEY_LOCAL_MACHINE, run.replace("Software", r"Software\WOW6432Node"))]
    found = {}
    for label, root, path in places:
        try:
            with winreg.OpenKey(root, path) as key:
                for number in range(winreg.QueryInfoKey(key)[1]):
                    name, value, _ = winreg.EnumValue(key, number)
                    if value:  # Windows ignores empty entries
                        found[f"{label}\\{path}\\{name}"] = str(value)
        except OSError:
            continue  # this key doesn't exist on every PC
    for variable in ("APPDATA", "PROGRAMDATA"):
        folder = Path(os.environ.get(variable, "")) / r"Microsoft\Windows\Start Menu\Programs\Startup"
        if folder.is_dir():
            for file in folder.iterdir():
                if file.is_file() and file.name.lower() != "desktop.ini":
                    found[str(file)] = f"SHA-256 {hash_file(file)}"
    return found

# ---------- 2. Detect ----------

hash_cache = {}

def get_hash(path):
    if path not in hash_cache:
        try:
            hash_cache[path] = hash_file(path)
        except OSError:
            hash_cache[path] = ""
    return hash_cache[path]

def decode_command(text):
    """Decode the hidden command in an encoded PowerShell command line."""
    try:
        return base64.b64decode(text + "=" * (-len(text) % 4)).decode("utf-16-le")
    except ValueError:
        return "(could not decode)"

def is_impostor(process):
    """True if this uses a Windows program's name but runs from the wrong folder."""
    name, path = process["name"].lower(), process["path"].lower()
    return bool(path) and name in REAL_FOLDERS and path.rpartition("\\")[0] not in REAL_FOLDERS[name]

def check_process(process, processes, known_bad):
    """Return a list of (severity, technique, message) for one program."""
    findings = []
    name, path, command = process["name"].lower(), process["path"].lower(), process["command"]
    parent = get_parent(process, processes)

    if path and get_hash(process["path"]) in known_bad:
        findings.append(("HIGH", "T1204.002", f"On your bad list: {known_bad[get_hash(process['path'])]}"))
    if parent and parent["name"].lower() in OFFICE_APPS and name in SHELLS:
        findings.append(("HIGH", "T1204.002",
                         f"Started by {parent['name']}, which is common with malicious documents"))
    if is_impostor(process):
        findings.append(("HIGH", "T1036.005", "Uses a Windows program's name but runs from the wrong folder"))
    if re.search(r"\.(pdf|docx?|xlsx?|jpg|png|txt)\.(exe|scr|com)$", name):
        findings.append(("HIGH", "T1036.007", "Program pretending to be a document"))
    if any(folder in path for folder in RISKY_FOLDERS):
        findings.append(("MEDIUM", "T1204.002", "Running from a temporary, public or downloads folder"))
    if name in ("powershell.exe", "pwsh.exe"):
        encoded = ENCODED.search(command)
        if encoded:
            findings.append(("MEDIUM", "T1027.010", f"Encoded PowerShell: {decode_command(encoded[1])[:200]}"))
    for program, pattern, technique, message in BAD_COMMANDS:
        if name == program and re.search(pattern, command, re.I):
            findings.append(("HIGH", technique, message))
    return findings

def show_findings(process, findings):
    for severity, technique, message in findings:
        print(f"{COLORS[severity]}[{severity}] {clean(process['name'])} (ID {process['id']}){RESET}"
              f"  {DIM}MITRE ATT&CK: {technique}{RESET}")
        print(f"   {clean(message)}")
    print(f"   {DIM}{clean(process['path'] or 'path hidden, needs administrator')}{RESET}\n")

# ---------- 3. Menu actions ----------

def scan():
    print("\nScanning running programs...\n")
    processes, known_bad = get_processes(), load_local_list()
    flagged = 0
    for process in processes.values():
        findings = check_process(process, processes, known_bad)
        if findings:
            flagged += 1
            show_findings(process, findings)
    hidden = sum(1 for p in processes.values() if not p["path"])
    color = YELLOW if flagged else GREEN
    print(f"{color}{len(processes)} programs checked, {flagged} flagged.{RESET}")
    if hidden:
        print(f"{DIM}{hidden} could only be partly checked. Run as administrator to see more.{RESET}")

def watch():
    known_bad = load_local_list()
    seen = {(p["id"], p["created"]) for p in get_processes().values()}
    print("\nWatching for new programs. Press Ctrl+C to stop.\n")
    try:
        while True:
            time.sleep(WATCH_SECONDS)
            processes = get_processes()
            for process in processes.values():
                if (process["id"], process["created"]) in seen:
                    continue
                seen.add((process["id"], process["created"]))
                parent = get_parent(process, processes)
                print(f"{DIM}{datetime.now():%H:%M:%S}{RESET} {clean(process['name'])} (ID {process['id']})"
                      f" started by {clean(parent['name']) if parent else 'unknown'}")
                findings = check_process(process, processes, known_bad)
                if findings:
                    show_findings(process, findings)
    except KeyboardInterrupt:
        print("\nStopped watching.")

def check_startup():
    current = get_startup_programs()
    if not BASELINE.exists():
        print("\nThese programs start with your PC. Check that you recognize them:")
        for place, command in current.items():
            print(f"  - {clean(place.rpartition(chr(92))[2])}\n    {DIM}{clean(command)}{RESET}")
        question = "\nSave this as your normal list? (y/n): "
    else:
        saved = json.loads(BASELINE.read_text(encoding="utf-8"))
        changed = {place: command for place, command in current.items() if saved.get(place) != command}
        removed = [place for place in saved if place not in current]
        if not changed and not removed:
            print(f"\n{GREEN}Nothing has changed. {len(current)} programs start with your PC.{RESET}")
            return
        print()
        for place, command in changed.items():
            word = "Changed" if place in saved else "New"
            print(f"{RED}[HIGH] {word} startup program{RESET}  {DIM}MITRE ATT&CK: T1547.001{RESET}")
            print(f"   {clean(place)}\n   {clean(command)}")
        for place in removed:
            print(f"{DIM}Removed: {clean(place)}{RESET}")
        question = "\nDo you recognize these changes and want to accept them? (y/n): "
    if input(question).strip().lower() == "y":
        BASELINE.write_text(json.dumps(current, indent=2), encoding="utf-8")
        print(f"{GREEN}Saved.{RESET}")

def ask_for_process(processes):
    answer = input("Program ID: ").strip()
    process = processes.get(int(answer)) if answer.isdecimal() else None
    if not process:
        print(f"{YELLOW}No running program has that ID.{RESET}")
    return process

def get_chain(process, processes):
    """Return this program, then the one that started it, and so on."""
    chain = []
    while process and process not in chain:
        chain.append(process)
        process = get_parent(process, processes)
    return chain

def investigate():
    processes = get_processes()
    process = ask_for_process(processes)
    if not process:
        return
    print("\nHow it was started:")
    for depth, step in enumerate(reversed(get_chain(process, processes))):
        print(f"  {'  ' * depth}- {clean(step['name'])} (ID {step['id']})")
    print(f"\nStarted: {process['created'][:19].replace('T', ' ')}")
    print(f"File:    {clean(process['path'] or 'hidden, needs administrator')}")
    print(f"Command: {clean(process['command'] or 'hidden, needs administrator')}")
    if process["path"]:
        print(f"SHA-256: {get_hash(process['path']) or 'could not read the file'}")

    connections = powershell(
        f"Get-NetTCPConnection -OwningProcess {process['id']} -State Established -ErrorAction SilentlyContinue"
        " | Select-Object RemoteAddress, RemotePort | ConvertTo-Json -Compress")
    print(f"\nNetwork connections: {len(connections)}")
    for c in connections:
        print(f"  - {c['RemoteAddress']} port {c['RemotePort']}")

    findings = check_process(process, processes, load_local_list())
    print()
    if findings:
        show_findings(process, findings)
    else:
        print(f"{GREEN}No rules matched this program.{RESET}")

def stop_program():
    processes = get_processes()
    process = ask_for_process(processes)
    if not process:
        return
    # protect this tool and the terminal it runs in
    own = [p["id"] for p in get_chain(processes.get(os.getpid()), processes)]
    # a fake svchost.exe in the wrong folder can be stopped, but the real one can't
    protected = process["name"].lower() in NEVER_STOP and not is_impostor(process)
    if process["id"] in own or protected:
        print(f"{RED}Not allowed: stopping {clean(process['name'])} could crash Windows or this tool.{RESET}")
        return

    print(f"\n{clean(process['name'])}\n{DIM}{clean(process['path'] or 'path hidden')}{RESET}")
    print(f"{YELLOW}Any unsaved work in this program will be lost.{RESET}")
    if input("Type STOP to end it: ").strip() != "STOP":
        print("Left running.")
        return
    latest = get_processes().get(process["id"])
    if not latest or latest["created"] != process["created"]:
        print("It has already closed.")
        return
    result = subprocess.run(["taskkill", "/PID", str(process["id"]), "/F"], capture_output=True)
    if result.returncode == 0:
        print(f"{GREEN}Stopped.{RESET}")
    else:
        print(f"{RED}Windows refused. You may need to run this as administrator.{RESET}")

MENU = {
    "1": ("Scan running programs", scan),
    "2": ("Watch for new programs live", watch),
    "3": ("Check startup programs", check_startup),
    "4": ("Investigate a program", investigate),
    "5": ("Stop a program", stop_program),
}

def main():
    banner("Mini EDR")
    if sys.platform != "win32":
        print(f"{YELLOW}This tool only works on Windows.{RESET}")
        return
    try:
        while True:
            for key, (label, _) in MENU.items():
                print(f"  {key}. {label}")
            choice = input("  q. Quit\n> ").strip().lower()
            if choice == "q":
                break
            if choice in MENU:
                try:
                    MENU[choice][1]()
                except (OSError, ValueError, subprocess.TimeoutExpired) as error:
                    print(f"{RED}That did not work: {error}{RESET}")
            else:
                print(f"{YELLOW}Please pick a number from the menu.{RESET}")
            print()
    except (EOFError, KeyboardInterrupt):
        print()

if __name__ == "__main__":
    main()

import os
import signal
import subprocess
import sys
from pathlib import Path

from branding import banner, ORANGE, GREEN, YELLOW, DIM, RESET

FOLDER = Path(__file__).parent

# to add a new tool, put it in one of these groups: (file name, name, what it does)
GROUPS = {
    "Detect": [
        ("siem.py", "Mini SIEM", "Collect logs, detect attacks and track alerts"),
        ("edr.py", "Mini EDR", "Watch this PC for suspicious programs"),
        ("log_analyzer.py", "Log Analyzer", "Find brute force attempts in SSH logs"),
        ("network_analyzer.py", "Network Analyzer", "Find suspicious traffic in a capture file"),
    ],
    "Investigate": [
        ("phishing_analyzer.py", "Phishing Email Analyzer", "Check a saved email for warning signs"),
        ("ioc_extractor.py", "IOC Extractor", "Pull IPs, links and hashes out of a file"),
        ("hash_lookup.py", "Hash Lookup", "Check if a file or hash is known to be bad"),
    ],
    "Check security": [
        ("port_scanner.py", "Port Scanner", "Find open ports on a computer"),
        ("password_checker.py", "Password Checker", "Rate a password and get tips"),
    ],
}

def clear_screen():
    if sys.stdout.isatty():
        os.system("cls" if os.name == "nt" else "clear")

def show_menu():
    """Print the menu and return {number: file name}."""
    banner("Main Menu")
    choices = {}
    for group, tools in GROUPS.items():
        print(f"{ORANGE}{group}{RESET}")
        for file, name, description in tools:
            number = str(len(choices) + 1)
            choices[number] = file
            print(f"  {number}. {name:<25}{DIM}{description}{RESET}")
        print()
    print("  q. Quit\n")
    return choices

def run_tool(file):
    """Run a tool as its own program, so an error in it can't close the menu."""
    clear_screen()
    # Ctrl+C should stop the tool, not this menu
    normal = signal.signal(signal.SIGINT, lambda *_: None)
    try:
        # start in the toolkit folder, so the sample files are always found
        result = subprocess.run([sys.executable, str(FOLDER / file)], cwd=FOLDER)
    finally:
        signal.signal(signal.SIGINT, normal)
    if result.returncode:
        print(f"\n{YELLOW}{file} stopped early.{RESET}")

def main():
    message = ""
    try:
        while True:
            clear_screen()
            choices = show_menu()
            if message:
                print(f"{YELLOW}{message}{RESET}")
            message = ""
            choice = input("Pick a tool: ").strip().lower()
            if choice == "q":
                break
            if choice in choices:
                run_tool(choices[choice])
                input(f"\n{DIM}Press Enter to go back to the menu...{RESET}")
            else:
                message = f"Please pick a number from 1 to {len(choices)}, or q to quit."
    except (EOFError, KeyboardInterrupt):
        print()
    print(f"{GREEN}Goodbye!{RESET}")

if __name__ == "__main__":
    main()

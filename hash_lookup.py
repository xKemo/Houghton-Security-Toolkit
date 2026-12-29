import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.request
from pathlib import Path

from branding import banner, GREEN, YELLOW, RED, DIM, RESET
from phishing_analyzer import clean

# your own list of bad hashes, checked first and without using the internet
LOCAL_LIST = Path(__file__).parent / "known_bad_hashes.txt"

VT_URL = "https://www.virustotal.com/api/v3/files/"
VT_WAIT_SECONDS = 15   # the free plan allows 4 lookups a minute
MALICIOUS_COUNT = 5    # this many antivirus engines must agree before we call it malicious

HASH = re.compile(r"\b(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})\b", re.I)

class LookupFailed(Exception):
    """VirusTotal could not be used. The message says why."""

def hash_file(path):
    with open(path, "rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()

def get_hashes(answer):
    """Turn what the user typed into a list of hashes to look up."""
    if HASH.fullmatch(answer):
        return [answer.lower()]
    path = Path(answer)
    if path.name.lower().endswith("_iocs.csv"):  # saved by ioc_extractor.py
        found = HASH.findall(path.read_text(encoding="utf-8", errors="replace"))
        return list(dict.fromkeys(h.lower() for h in found))
    # any other file is hashed here, so the file itself never leaves this computer
    return [hash_file(path)]

def load_local_list():
    """Return {hash: description} from known_bad_hashes.txt."""
    known = {}
    if LOCAL_LIST.exists():
        for line in LOCAL_LIST.read_text(encoding="utf-8", errors="replace").splitlines():
            value, _, description = line.strip().partition(" ")
            if HASH.fullmatch(value):
                known[value.lower()] = description.strip() or "no description"
    return known

def ask_virustotal(file_hash, key):
    """Return VirusTotal's details for a hash, or None if it has never seen it."""
    request = urllib.request.Request(VT_URL + file_hash, headers={"x-apikey": key})
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            return json.load(response)["data"]["attributes"]
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        reasons = {401: "your API key was not accepted",
                   429: "you have reached your lookup limit, try again later"}
        raise LookupFailed(reasons.get(error.code, f"it returned error {error.code}"))
    except (OSError, ValueError, KeyError) as error:
        raise LookupFailed(f"could not get an answer ({error})")

def show_virustotal(details):
    if details is None:
        print(f"{YELLOW}  VirusTotal: never seen. That does not mean it is safe.{RESET}")
        return
    stats = details.get("last_analysis_stats", {})
    bad = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    total = bad + suspicious + stats.get("undetected", 0) + stats.get("harmless", 0)
    if not total:
        print(f"{YELLOW}  VirusTotal: known, but it has no scan results{RESET}")
    elif bad >= MALICIOUS_COUNT:
        print(f"{RED}  VirusTotal: MALICIOUS, flagged by {bad} of {total} engines{RESET}")
    elif bad or suspicious:
        print(f"{YELLOW}  VirusTotal: SUSPICIOUS, flagged by {bad + suspicious} of {total} engines{RESET}")
    else:
        print(f"{GREEN}  VirusTotal: no detections from {total} engines{RESET}")

    threat = details.get("popular_threat_classification", {}).get("suggested_threat_label")
    for label, value in (("Threat", threat), ("File name", details.get("meaningful_name")),
                         ("File type", details.get("type_description"))):
        if value:
            print(f"  {label}: {clean(value)}")
    print(f"  {DIM}https://www.virustotal.com/gui/file/{details.get('sha256', '')}{RESET}")

def main():
    banner("Hash Lookup")
    answer = input("Enter a hash, a file path or an _iocs.csv file: ").strip().strip('"')
    if not answer:
        print(f"{YELLOW}Nothing entered.{RESET}")
        return
    try:
        hashes = get_hashes(answer)
    except OSError as error:
        print(f"{RED}That is not a valid hash or a file I can open: {error}{RESET}")
        return
    if not hashes:
        print(f"{YELLOW}No hashes found in that file.{RESET}")
        return

    known = load_local_list()
    key = os.environ.get("VT_API_KEY", "").strip()
    if not key:
        print(f"{YELLOW}No VirusTotal key set (VT_API_KEY), so only checking your own list.{RESET}")

    for number, file_hash in enumerate(hashes):
        if key and number:
            print(f"\n{DIM}Waiting {VT_WAIT_SECONDS} seconds (free plan limit)...{RESET}")
            time.sleep(VT_WAIT_SECONDS)
        print(f"\n{file_hash}")
        if file_hash in known:
            print(f"{RED}  Your list: KNOWN BAD, {clean(known[file_hash])}{RESET}")
        else:
            print("  Your list: not found")
        if key:
            try:
                show_virustotal(ask_virustotal(file_hash, key))
            except LookupFailed as error:
                print(f"{RED}  VirusTotal: {error}{RESET}")
                key = ""  # don't keep trying, but still check the local list

if __name__ == "__main__":
    main()

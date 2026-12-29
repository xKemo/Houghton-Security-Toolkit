import csv
import hashlib
import ipaddress
import re
from email import message_from_binary_file, policy
from pathlib import Path

from branding import banner, GREEN, YELLOW, RED, RESET
from phishing_analyzer import defang, host_of, read_body

IP = r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\.?\d)"
URL = r"https?://[^\s<>\"']+"
EMAIL = r"\b\w[\w.+-]*@(?:[\w-]+\.)+[a-z]{2,}\b"
DOMAIN = r"\b(?:[a-z0-9][a-z0-9-]*\.)+[a-z]{2,}\b"

# these need no extra checks: a hash is always an exact number of 0-9 and a-f characters
SIMPLE_PATTERNS = {
    "SHA-256 hashes": r"\b[a-f0-9]{64}\b",
    "SHA-1 hashes": r"\b[a-f0-9]{40}\b",
    "MD5 hashes": r"\b[a-f0-9]{32}\b",
    "CVE numbers": r"\bcve-\d{4}-\d{4,}\b",
}

# names with these endings are treated as files, not domains
FILE_ENDINGS = {"exe", "dll", "js", "vbs", "bat", "cmd", "ps", "pdf", "doc", "docx", "docm",
                "xls", "xlsx", "xlsm", "txt", "log", "csv", "html", "htm", "php", "jpg", "png",
                "gif", "zip", "rar", "iso", "lnk", "py", "sh", "eml", "json", "xml", "conf"}

def refang(text):
    """Undo defanging, because reports often write hxxp://evil[.]com"""
    text = re.sub(r"hxxp", "http", text, flags=re.I)
    text = re.sub(r"\[\.\]|\(\.\)|\[dot\]", ".", text, flags=re.I)
    text = re.sub(r"\[@\]|\[at\]", "@", text, flags=re.I)
    return text.replace("[:]", ":").replace("[://]", "://")

def is_real_ip(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False

def find(pattern, text):
    return set(re.findall(pattern, text, re.I))

def extract(text):
    """Return {type: sorted list of IOCs} for everything found in the text."""
    text = refang(text)
    urls = {url.rstrip(".,;:!?)]}") for url in find(URL, text)}
    emails = {email.lower() for email in find(EMAIL, text)}

    # take links and emails out first, so parts of them aren't mistaken for domains
    rest = re.sub(EMAIL, " ", re.sub(URL, " ", text, flags=re.I), flags=re.I)
    domains = {d.lower() for d in find(DOMAIN, rest)
               if d.lower().rpartition(".")[2] not in FILE_ENDINGS}
    domains |= {email.partition("@")[2] for email in emails}
    domains |= {host_of(url) for url in urls if "." in host_of(url) and not is_real_ip(host_of(url))}

    results = {
        "IP addresses": {ip for ip in find(IP, text) if is_real_ip(ip)},
        "Domains": domains,
        "Links": urls,
        "Email addresses": emails,
    }
    for name, pattern in SIMPLE_PATTERNS.items():
        found = find(pattern, text)
        results[name] = {f.upper() if name == "CVE numbers" else f.lower() for f in found}
    return {name: sorted(found) for name, found in results.items() if found}

def read_text(path):
    """Read a text file, or decode an email so hidden links and attachments are included."""
    if path.suffix.lower() != ".eml":
        return path.read_text(encoding="utf-8", errors="replace")
    with open(path, "rb") as file:
        msg = message_from_binary_file(file, policy=policy.default)
    text, links, attachments = read_body(msg)
    lines = [str(value) for header in ("From", "Reply-To", "Return-Path", "Subject", "Received")
             for value in msg.get_all(header, [])]
    lines += [text] + [url for url, _ in links]
    lines += [hashlib.sha256(data).hexdigest() for _, data in attachments]
    return "\n".join(lines)

def save(results, path):
    with open(path, "w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(["type", "ioc"])
        for name, found in results.items():
            writer.writerows([name, defang(item)] for item in found)

def main():
    banner("IOC Extractor")
    answer = input("Enter file path (press Enter for sample_report.txt): ").strip().strip('"')
    path = Path(answer or "sample_report.txt")
    try:
        results = extract(read_text(path))
    except OSError as error:
        print(f"{RED}Could not open that file: {error}{RESET}")
        return
    if not results:
        print(f"{YELLOW}No IOCs found.{RESET}")
        return

    for name, found in results.items():
        print(f"\n{name} ({len(found)}):")
        for item in found:
            print(f"{GREEN}  - {defang(item)}{RESET}")

    output = path.with_name(f"{path.stem}_iocs.csv")
    if input(f"\nSave these to {output.name}? (y/n): ").strip().lower() == "y":
        try:
            save(results, output)
            print(f"{GREEN}Saved.{RESET}")
        except OSError as error:
            print(f"{RED}Could not save: {error}{RESET}")

if __name__ == "__main__":
    main()

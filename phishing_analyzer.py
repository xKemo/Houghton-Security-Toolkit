import hashlib
import ipaddress
import re
from email import message_from_binary_file, policy
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import urlsplit

from branding import banner, GREEN, YELLOW, RED, RESET

# total points needed for each verdict
SUSPICIOUS_SCORE = 2
PHISHING_SCORE = 5

RISKY_FILES = (".exe", ".scr", ".js", ".vbs", ".bat", ".cmd", ".ps1", ".msi", ".hta",
               ".lnk", ".iso", ".img", ".html", ".htm", ".docm", ".xlsm")
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "ow.ly", "cutt.ly", "rebrand.ly"}
PRESSURE_PHRASES = ("urgent", "immediately", "within 24 hours", "account suspended",
                    "account will be", "verify your account", "confirm your password",
                    "unusual activity", "final notice")

class LinkParser(HTMLParser):
    """Collects the readable text and the (address, visible text) of each link."""
    def __init__(self):
        super().__init__()
        self.links = []
        self.text = []
        self.href = None
        self.link_text = ""

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self.href = dict(attrs).get("href")
            self.link_text = ""

    def handle_data(self, data):
        self.text.append(data)
        self.link_text += data

    def handle_endtag(self, tag):
        if tag == "a" and self.href:
            self.links.append((self.href.strip(), self.link_text.strip()))
            self.href = None

def clean(text):
    """Remove hidden control characters, so an email can't mess with your terminal."""
    return "".join(c if c.isprintable() else " " for c in str(text))

def defang(text):
    """Make a link or address unclickable: http://a.com becomes hxxp://a[.]com"""
    return clean(text).replace("http", "hxxp").replace(".", "[.]")

def domain_of(address):
    return address.rpartition("@")[2].lower().strip(". ")

def main_domain(domain):
    """mail.shop.com becomes shop.com, and mail.shop.co.uk becomes shop.co.uk"""
    parts = domain.split(".")
    short_ending = len(parts) > 2 and len(parts[-1]) == 2 and len(parts[-2]) <= 3
    return ".".join(parts[-3:] if short_ending else parts[-2:])

def host_of(url):
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""

def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False

def get_address(msg, header):
    """Return (display name, email address) from a header."""
    addresses = getattr(msg[header], "addresses", ())
    if addresses:
        return addresses[0].display_name, addresses[0].addr_spec
    return parseaddr(str(msg[header] or ""))

def read_auth_results(msg):
    """Return the SPF, DKIM and DMARC results recorded by the receiving mail server."""
    results = {}
    # the newest header is first; older ones could have been faked by the sender
    for header in msg.get_all("Authentication-Results", []):
        found = {}
        for check, result in re.findall(r"(?:^|;)\s*(spf|dkim|dmarc)=(\w+)", str(header), re.I):
            found.setdefault(check.lower(), []).append(result.lower())
        for check, values in found.items():
            results.setdefault(check, "pass" if "pass" in values else values[0])
    return results

def read_body(msg):
    """Return the text, links and attachments in the email."""
    text, links, attachments = "", [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        data = part.get_payload(decode=True) or b""
        if part.get_filename() or part.is_attachment():
            attachments.append((part.get_filename() or "(no name)", data))
        elif part.get_content_maintype() == "text":
            try:
                content = data.decode(part.get_content_charset() or "utf-8", "replace")
            except LookupError:
                content = data.decode("utf-8", "replace")
            if part.get_content_subtype() == "html":
                parser = LinkParser()
                parser.feed(content)
                links += parser.links
                content = " ".join(parser.text)
            links += [(url, "") for url in re.findall(r"https?://[^\s<>\"']+", content)]
            text += " " + content
    return text, links, attachments

def check_sender(msg):
    findings = []
    name, sender = get_address(msg, "From")
    sender_domain = main_domain(domain_of(sender))

    results = read_auth_results(msg)
    for check, points in (("dmarc", 3), ("spf", 2), ("dkim", 2)):
        if results.get(check) in ("fail", "softfail"):
            findings.append((points, f"{check.upper()} check failed, the sender may be faked"))

    reply_to = get_address(msg, "Reply-To")[1]
    if reply_to and main_domain(domain_of(reply_to)) != sender_domain:
        findings.append((2, f"Replies go to a different domain: {defang(reply_to)}"))

    # weak sign on its own, because many real newsletters do this too
    return_path = parseaddr(str(msg["Return-Path"] or ""))[1]
    if return_path and main_domain(domain_of(return_path)) != sender_domain:
        findings.append((1, f"Return-Path is a different domain: {defang(return_path)}"))

    shown = re.search(r"[\w.+-]+@([\w-]+\.[\w.-]+)", name)
    if shown and main_domain(shown[1].lower()) != sender_domain:
        findings.append((3, f"Sender name shows a different address: {defang(shown[0])}"))
    return findings

def check_links(links):
    findings = []
    for url, shown_text in links:
        host = host_of(url)
        if not host:
            continue
        shown = re.match(r"(?:https?://)?((?:[\w-]+\.)+[a-z]{2,})(?:[/:?\s]|$)", shown_text, re.I)
        if shown and main_domain(shown[1].lower()) != main_domain(host):
            findings.append((3, f"Link shows {defang(shown[1])} but goes to {defang(host)}"))
        if is_ip(host):
            findings.append((2, f"Link goes to an IP address: {defang(url)}"))
        if "xn--" in host:
            findings.append((2, f"Link may use lookalike letters: {defang(host)}"))
        if host in SHORTENERS:
            findings.append((1, f"Shortened link hides where it goes: {defang(url)}"))
    return findings

def check_attachments(attachments):
    return [(3, f"Risky attachment type: {clean(name)}") for name, _ in attachments
            if name.lower().strip().endswith(RISKY_FILES)]

def check_wording(text):
    text = " ".join(text.lower().split())
    found = [phrase for phrase in PRESSURE_PHRASES if phrase in text]
    return [(1, f"Pressure wording: {', '.join(found)}")] if found else []

def main():
    banner("Phishing Email Analyzer")
    path = input("Enter .eml file path (press Enter for sample_phishing.eml): ").strip().strip('"')
    try:
        with open(path or "sample_phishing.eml", "rb") as file:
            msg = message_from_binary_file(file, policy=policy.default)
    except OSError as error:
        print(f"{RED}Could not open that file: {error}{RESET}")
        return
    if not msg["From"]:
        print(f"{YELLOW}No sender found. Is this a saved .eml email?{RESET}")
        return

    text, links, attachments = read_body(msg)
    findings = check_sender(msg) + check_links(links) + check_attachments(attachments)
    findings += check_wording(f"{msg['Subject'] or ''} {text}")
    findings = sorted(set(findings), reverse=True)

    name, sender = get_address(msg, "From")
    results = read_auth_results(msg)
    print(f"\nFrom:    {clean(name)} <{defang(sender)}>")
    print(f"Subject: {clean(msg['Subject'] or '(none)')}")
    print("Checks:  " + ", ".join(f"{c.upper()} {results.get(c, 'not recorded')}"
                                  for c in ("spf", "dkim", "dmarc")))

    urls = list(dict.fromkeys(url for url, _ in links if host_of(url)))
    if urls:
        print("\nLinks (made unclickable):")
        for url in urls:
            print(f"  - {defang(url)}")
    if attachments:
        print("\nAttachments:")
        for filename, data in attachments:
            print(f"  - {clean(filename)}\n    SHA-256: {hashlib.sha256(data).hexdigest()}")
    if findings:
        print("\nWarning signs:")
        for points, message in findings:
            print(f"  [+{points}] {message}")

    score = sum(points for points, _ in findings)
    if score >= PHISHING_SCORE:
        print(f"\n{RED}Verdict: LIKELY PHISHING (score {score}, MITRE ATT&CK T1566){RESET}")
    elif score >= SUSPICIOUS_SCORE:
        print(f"\n{YELLOW}Verdict: SUSPICIOUS (score {score}), check it by hand{RESET}")
    else:
        print(f"\n{GREEN}Verdict: Few or no warning signs (score {score}). This does not prove it is safe.{RESET}")

if __name__ == "__main__":
    main()

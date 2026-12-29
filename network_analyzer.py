import ipaddress
import re
import statistics
import struct
from collections import Counter, defaultdict
from datetime import datetime

from branding import banner, GREEN, YELLOW, RED, DIM, RESET
from phishing_analyzer import clean, defang, main_domain

# port scan: one IP tries this many ports on one computer within this many seconds
SCAN_PORTS = 15
SCAN_SECONDS = 60
# beaconing: at least this many connections, with almost the same wait between each one
BEACON_CONNECTIONS = 6
BEACON_MIN_WAIT = 5       # seconds
BEACON_VARIATION = 0.1    # the wait may vary by about 10%
# DNS tunneling: this many different, very long names under one domain
TUNNEL_NAMES = 10
TUNNEL_LENGTH = 30

SYN, ACK = 0x02, 0x10
MAX_BLOCK = 64 * 1024 * 1024  # anything bigger means the file is damaged

# ---------- 1. Read the capture file ----------

def read_exact(file, size):
    """Read exactly this many bytes, or return None at the end of the file."""
    if size > MAX_BLOCK:
        raise ValueError("the file looks damaged")
    data = file.read(size)
    return data if len(data) == size else None

def read_pcap(file, magic):
    """Read the older .pcap format. Yields (time, link type, packet bytes)."""
    order = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    fraction = 1e9 if magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") else 1e6
    header = read_exact(file, 20)
    if not header:
        return
    link_type = struct.unpack(order + "I", header[16:])[0] & 0xFFFF
    while head := read_exact(file, 16):
        seconds, part, size, _ = struct.unpack(order + "IIII", head)
        data = read_exact(file, size)
        if data is None:
            return
        yield seconds + part / fraction, link_type, data

def clock_units(options, order):
    """Find how many clock units make a second (a pcapng interface setting)."""
    while len(options) >= 4:
        code, size = struct.unpack(order + "HH", options[:4])
        if code == 0:
            break
        if code == 9 and size == 1:
            value = options[4]
            return 2 ** (value & 0x7F) if value & 0x80 else 10 ** value
        options = options[4 + size + (-size % 4):]
    return 10 ** 6

def read_pcapng(file):
    """Read .pcapng, the format Wireshark saves by default."""
    order, interfaces = "<", []
    file.seek(0)
    while head := read_exact(file, 8):
        if head[:4] == b"\x0a\x0d\x0d\x0a":  # start of a section, which sets the byte order
            mark = read_exact(file, 4)
            if mark is None:
                return
            order = "<" if mark == b"\x4d\x3c\x2b\x1a" else ">"
            interfaces = []
            size = struct.unpack(order + "I", head[4:])[0]
            if size < 28 or read_exact(file, size - 12) is None:
                return
            continue
        kind, size = struct.unpack(order + "II", head)
        if size < 12:
            raise ValueError("the file looks damaged")
        body = read_exact(file, size - 8)
        if body is None:
            return
        if kind == 1:    # describes a network interface
            link_type = struct.unpack(order + "H", body[:2])[0]
            interfaces.append((link_type, clock_units(body[8:-4], order)))
        elif kind == 6:  # a packet
            number, high, low, length, _ = struct.unpack(order + "IIIII", body[:20])
            if number < len(interfaces):
                link_type, units = interfaces[number]
                yield ((high << 32) + low) / units, link_type, body[20:20 + length]

def read_packets(path):
    with open(path, "rb") as file:
        magic = file.read(4)
        if magic == b"\x0a\x0d\x0d\x0a":
            yield from read_pcapng(file)
        elif magic in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
            yield from read_pcap(file, magic)
        else:
            raise ValueError("this is not a .pcap or .pcapng file")

# ---------- 2. Decode each packet ----------

def find_ip_packet(link_type, data):
    """Remove the outer network layer and return the IP packet inside, or None."""
    if link_type == 1:      # Ethernet and most Wi-Fi captures
        kind, start = data[12:14], 14
        while kind in (b"\x81\x00", b"\x88\xa8"):  # skip VLAN tags
            kind, start = data[start + 2:start + 4], start + 4
        return data[start:] if kind in (b"\x08\x00", b"\x86\xdd") else None
    if link_type == 113:    # Linux "any" interface
        return data[16:] if data[14:16] in (b"\x08\x00", b"\x86\xdd") else None
    if link_type == 0:      # loopback (this computer talking to itself)
        return data[4:]
    if link_type in (12, 101):
        return data
    return None

def decode(time, link_type, data):
    """Return the useful parts of a packet as a dictionary, or None if it isn't IP."""
    data = find_ip_packet(link_type, data)
    if not data:
        return None
    if data[0] >> 4 == 4:
        header, total = (data[0] & 15) * 4, struct.unpack("!H", data[2:4])[0]
        protocol, source, target = data[9], data[12:16], data[16:20]
        later_fragment = struct.unpack("!H", data[6:8])[0] & 0x1FFF
        body = data[header:total or None]  # total is 0 when the network card splits packets
    elif data[0] >> 4 == 6:
        protocol, source, target, later_fragment = data[6], data[8:24], data[24:40], 0
        body = data[40:]
    else:
        return None

    packet = {"time": time, "source": str(ipaddress.ip_address(source)),
              "target": str(ipaddress.ip_address(target)), "size": len(data),
              "protocol": "Other", "source_port": 0, "port": 0, "flags": 0, "payload": b""}
    if later_fragment:
        return packet
    if protocol == 6:
        packet["protocol"], packet["flags"] = "TCP", body[13]
        packet["payload"] = body[(body[12] >> 4) * 4:]
    elif protocol == 17:
        packet["protocol"], packet["payload"] = "UDP", body[8:]
    elif protocol in (1, 58):
        packet["protocol"] = "ICMP"
    if protocol in (6, 17):
        packet["source_port"], packet["port"] = struct.unpack("!HH", body[:4])
    return packet

def dns_question(packet):
    """Return the name being looked up if this packet is a DNS question."""
    data = packet["payload"]
    if packet["protocol"] != "UDP" or packet["port"] != 53 or len(data) < 13 or data[2] & 0x80:
        return None
    labels, spot = [], 12
    while spot < len(data) and 0 < data[spot] < 64:
        labels.append(data[spot + 1:spot + 1 + data[spot]].decode("ascii", "replace"))
        spot += data[spot] + 1
    return ".".join(labels).lower() or None

# ---------- 3. Detect: each rule returns a list of (rule, technique, message) ----------

def new_connections(packets):
    """Group connection attempts by (source, target), without counting retries twice."""
    groups, seen = defaultdict(list), set()
    for p in packets:
        if p["protocol"] == "TCP" and p["flags"] & (SYN | ACK) == SYN:
            attempt = (p["source"], p["source_port"], p["target"], p["port"])
            if attempt not in seen:
                seen.add(attempt)
                groups[p["source"], p["target"]].append((p["time"], p["port"]))
    return groups

def rule_port_scan(packets):
    findings = []
    for (source, target), attempts in new_connections(packets).items():
        attempts.sort()
        start, in_window = 0, Counter()
        for time, port in attempts:
            in_window[port] += 1
            while time - attempts[start][0] > SCAN_SECONDS:
                old = attempts[start][1]
                in_window[old] -= 1
                if not in_window[old]:
                    del in_window[old]
                start += 1
            if len(in_window) >= SCAN_PORTS:
                total = len({port for _, port in attempts})
                findings.append(("Port scan", "T1046", f"{source} tried {total} ports on {target}"))
                break
    return findings

def rule_beaconing(packets):
    findings = []
    for (source, target), attempts in new_connections(packets).items():
        by_port = defaultdict(list)
        for time, port in sorted(attempts):
            by_port[port].append(time)
        for port, times in by_port.items():
            if len(times) < BEACON_CONNECTIONS:
                continue
            waits = [later - earlier for earlier, later in zip(times, times[1:])]
            average = statistics.mean(waits)
            if average >= BEACON_MIN_WAIT and statistics.pstdev(waits) / average <= BEACON_VARIATION:
                findings.append(("Possible beaconing", "T1071",
                                 f"{source} connected to {target} port {port} "
                                 f"{len(times)} times, about every {average:.0f} seconds"))
    return findings

def rule_clear_passwords(packets):
    """Find logins sent without encryption. The password itself is never shown."""
    found = {}
    for p in packets:
        data = p["payload"]
        if p["protocol"] != "TCP" or not data:
            continue
        kind = None
        if p["port"] == 21 and data[:5].upper() == b"PASS ":
            kind = "FTP"
        elif re.match(rb"(GET|POST|PUT|HEAD|DELETE|PATCH|OPTIONS) ", data):
            headers, _, body = data.partition(b"\r\n\r\n")
            if (re.search(rb"\r\nAuthorization: Basic ", headers, re.I)
                    or re.search(rb"(^|&)(password|passwd|pass|pwd)=", body, re.I)):
                kind = "HTTP"
        if kind:
            found[p["source"], p["target"], kind] = True
    return [("Password sent unencrypted", "T1040", f"{source} sent a password to {target} over {kind}")
            for source, target, kind in found]

def rule_dns_tunnel(packets):
    names = defaultdict(set)
    for p in packets:
        name = dns_question(p)
        if name:
            domain = main_domain(name)
            if len(name) - len(domain) >= TUNNEL_LENGTH:
                names[p["source"], domain].add(name)
    return [("Possible DNS tunneling", "T1071.004",
             f"{source} looked up {len(found)} long names under {defang(domain)}")
            for (source, domain), found in names.items() if len(found) >= TUNNEL_NAMES]

RULES = [rule_port_scan, rule_beaconing, rule_clear_passwords, rule_dns_tunnel]

# ---------- 4. Show the results ----------

def show_summary(packets):
    start, end = (f(p["time"] for p in packets) for f in (min, max))
    print(f"\nPackets:   {len(packets)} over {end - start:.0f} seconds")
    print(f"Started:   {datetime.fromtimestamp(start):%Y-%m-%d %H:%M:%S}")
    kinds = Counter(p["protocol"] for p in packets)
    print("Protocols: " + ", ".join(f"{kind} {count}" for kind, count in kinds.most_common()))

    traffic = Counter()
    for p in packets:
        traffic[tuple(sorted((p["source"], p["target"])))] += p["size"]
    print("\nBusiest conversations:")
    for (one, two), size in traffic.most_common(5):
        print(f"  - {one} <-> {two}: {size / 1024:.1f} KB")

    domains = Counter(main_domain(name) for name in map(dns_question, packets) if name)
    if domains:
        print("\nMost looked up domains:")
        for domain, count in domains.most_common(5):
            print(f"  - {defang(domain)}: {count}")

def main():
    banner("Network Analyzer")
    path = input("Enter .pcap or .pcapng path (press Enter for sample_traffic.pcap): ").strip().strip('"')
    packets, skipped = [], 0
    try:
        for time, link_type, data in read_packets(path or "sample_traffic.pcap"):
            try:
                packet = decode(time, link_type, data)
            except (struct.error, IndexError, ValueError):
                packet = None  # cut short or damaged
            if packet:
                packets.append(packet)
            else:
                skipped += 1
    except (OSError, ValueError, struct.error) as error:
        print(f"{RED}Could not read that file: {error}{RESET}")
        return
    if not packets:
        print(f"{YELLOW}No IP traffic found ({skipped} packets skipped).{RESET}")
        return

    show_summary(packets)
    if skipped:
        print(f"\n{DIM}{skipped} packets skipped (not IP traffic, or damaged){RESET}")

    findings = [finding for rule in RULES for finding in rule(packets)]
    if not findings:
        print(f"\n{GREEN}No warning signs found. This does not prove the traffic is safe.{RESET}")
        return
    print(f"\nWarning signs ({len(findings)}):")
    for rule, technique, message in findings:
        print(f"{RED}  - {rule}{RESET} {DIM}(MITRE ATT&CK {technique}){RESET}")
        print(f"    {clean(message)}")

if __name__ == "__main__":
    main()

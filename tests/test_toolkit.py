"""Run from the toolkit folder with: python -m unittest discover -s tests -v"""
import base64
import contextlib
import io
import socket
import sys
import tempfile
import unittest
from email import message_from_binary_file, policy
from pathlib import Path
from unittest.mock import patch

FOLDER = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(FOLDER))

import edr
import hash_lookup
import ioc_extractor
import log_analyzer
import network_analyzer
import phishing_analyzer
import port_scanner
import siem
from password_checker import check_password


def run_main(module, *answers):
    """Run a tool with typed answers and return what it printed."""
    output = io.StringIO()
    with patch("builtins.input", side_effect=answers), contextlib.redirect_stdout(output):
        module.main()
    return output.getvalue()


class PasswordTests(unittest.TestCase):
    def check(self, rating, *passwords):
        for password in passwords:
            with self.subTest(password=password):
                self.assertEqual(check_password(password)[0], rating)

    def test_long_passphrase_is_strong(self):
        self.check("STRONG !", "correct horse battery staple", "Tr4vel-Mug-92")

    def test_short_password_is_not_strong(self):
        self.check("Ehh", "Abcdef1!")

    def test_weak_passwords(self):
        self.check("Weak !", "", "aB3!x", "P@ssw0rd1!", "passwordpassword", "a" * 20)

    def test_long_number_is_not_strong(self):
        self.check("Ehh", "8305719264830571")

    def test_anything_below_strong_gets_a_tip(self):
        for password in ("", "Abcdef1!", "8305719264830571", "password"):
            self.assertTrue(check_password(password)[1])


class PortScannerTests(unittest.TestCase):
    def test_bad_ports_are_asked_again(self):
        with patch.object(port_scanner, "scan_port", return_value=False) as scan:
            output = run_main(port_scanner, "127.0.0.1", "abc", "0", "20", "10", "70000", "22")
        self.assertEqual([call.args[1] for call in scan.call_args_list], [20, 21, 22])
        self.assertEqual(output.count("Please enter a number"), 4)

    def test_unknown_host(self):
        with patch("socket.gethostbyname", side_effect=socket.gaierror):
            self.assertIn("Could not find", run_main(port_scanner, "nowhere.example"))

    def test_finds_open_port(self):
        with socket.create_server(("127.0.0.1", 0)) as server:
            port = server.getsockname()[1]
            self.assertTrue(port_scanner.scan_port("127.0.0.1", port))
        self.assertFalse(port_scanner.scan_port("127.0.0.1", port))


class LogAnalyzerTests(unittest.TestCase):
    def test_sample_log(self):
        alerts = log_analyzer.find_brute_force(log_analyzer.read_logins(FOLDER / "sample_auth.log"))
        self.assertEqual(set(alerts), {"203.0.113.45", "198.51.100.7"})
        self.assertEqual([user for _, user in alerts["198.51.100.7"]["break_ins"]], ["deploy"])


class SiemTests(unittest.TestCase):
    def analyze(self, log_folder):
        """Import a folder into a temporary database. Returns (events, alerts)."""
        with tempfile.TemporaryDirectory() as folder:
            with (patch.object(siem, "DATABASE", Path(folder) / "test.db"),
                  patch.object(siem, "LOG_FOLDER", Path(log_folder)),
                  contextlib.redirect_stdout(io.StringIO())):
                db = siem.open_database()
                try:
                    for _ in range(2):  # importing twice must not add duplicates
                        siem.import_logs(db)
                        siem.run_rules(db)
                    return (db.execute("SELECT * FROM events ORDER BY time, id").fetchall(),
                            db.execute("SELECT * FROM alerts").fetchall())
                finally:
                    db.close()

    def test_sample_logs(self):
        events, alerts = self.analyze(FOLDER / "logs")
        self.assertEqual(len(events), 47)
        self.assertEqual({(a["rule"], a["ip"]) for a in alerts}, {
            ("SSH brute force", "203.0.113.45"),
            ("SSH brute force", "198.51.100.7"),
            ("Login after brute force", "198.51.100.7"),
            ("Password spraying", "203.0.113.45"),
            ("Web scanning", "203.0.113.45"),
            ("Web attack attempt", "203.0.113.45"),
            ("Attack on multiple systems", "203.0.113.45"),
        })

    def test_time_zones_line_up(self):
        # one brute force, recorded by two servers in different time zones
        line = "2026-12-26T{}:00:{:02}{} web01 sshd[1]: Failed password for root from 203.0.113.9 port 5 ssh2"
        lines = [line.format("09", n, "+00:00") for n in range(5)]
        lines += [line.format("04", n, "-05:00") for n in range(5, 10)]
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "auth.log").write_text("\n".join(lines), encoding="utf-8")
            events, alerts = self.analyze(folder)
        self.assertEqual(events[-1]["time"], "2026-12-26 09:00:09")
        self.assertEqual([a["rule"] for a in alerts], ["SSH brute force"])


class PhishingTests(unittest.TestCase):
    def score(self, name):
        with open(FOLDER / name, "rb") as file:
            msg = message_from_binary_file(file, policy=policy.default)
        text, links, attachments = phishing_analyzer.read_body(msg)
        findings = (phishing_analyzer.check_sender(msg) + phishing_analyzer.check_links(links)
                    + phishing_analyzer.check_attachments(attachments)
                    + phishing_analyzer.check_wording(f"{msg['Subject']} {text}"))
        return sum(points for points, _ in set(findings))

    def test_sample_emails(self):
        self.assertGreaterEqual(self.score("sample_phishing.eml"), phishing_analyzer.PHISHING_SCORE)
        self.assertEqual(self.score("sample_safe.eml"), 0)


class IocTests(unittest.TestCase):
    def test_sample_report(self):
        found = ioc_extractor.extract(ioc_extractor.read_text(FOLDER / "sample_report.txt"))
        self.assertEqual(found["IP addresses"], ["198.51.100.7", "203.0.113.80"])
        self.assertEqual(found["CVE numbers"], ["CVE-2021-44228"])
        self.assertNotIn("notes.txt", found["Domains"])


class HashTests(unittest.TestCase):
    def test_local_list(self):
        self.assertIn("44d88612fea8a8f36de82e1278abb02f", hash_lookup.load_local_list())


class NetworkTests(unittest.TestCase):
    def test_sample_capture(self):
        packets = [network_analyzer.decode(*packet)
                   for packet in network_analyzer.read_packets(FOLDER / "sample_traffic.pcap")]
        packets = [p for p in packets if p]
        found = [finding[0] for rule in network_analyzer.RULES for finding in rule(packets)]
        self.assertEqual(found, ["Port scan", "Possible beaconing", "Password sent unencrypted",
                                 "Possible DNS tunneling"])


class EdrTests(unittest.TestCase):
    """These use made-up programs, so they run on any system."""
    def check(self, name, path="", command="", parent=None):
        process = {"id": 2, "parent": 1, "name": name, "path": path, "command": command, "created": "2"}
        processes = {2: process}
        if parent:
            processes[1] = {"id": 1, "parent": 0, "name": parent, "path": "", "command": "", "created": "1"}
        return [technique for _, technique, _ in edr.check_process(process, processes, {})]

    def test_word_starting_powershell(self):
        self.assertEqual(self.check("powershell.exe", parent="WINWORD.EXE"), ["T1204.002"])

    def test_fake_svchost(self):
        self.assertEqual(self.check("svchost.exe", r"C:\Fake\svchost.exe"), ["T1036.005"])
        self.assertEqual(self.check("svchost.exe", edr.WINDOWS + r"\system32\svchost.exe"), [])

    def test_encoded_powershell(self):
        hidden = base64.b64encode("Write-Output hello".encode("utf-16-le")).decode()
        self.assertEqual(self.check("powershell.exe", command=f"powershell.exe -enc {hidden}"), ["T1027.010"])
        self.assertEqual(edr.decode_command(hidden), "Write-Output hello")

    def test_normal_program(self):
        self.assertEqual(self.check("notepad.exe", r"C:\Tools\notepad.exe", parent="explorer.exe"), [])


if __name__ == "__main__":
    unittest.main()

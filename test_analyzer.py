import csv
import json
import os
import shutil
import sys
import tempfile
import unittest

PROJECT_FOLDER = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_FOLDER)

from analyzer import analyze, risk_level
from detector import DEFAULT_SETTINGS, ip_kind, is_unusual_hour
from log_reader import find_ip, read_log_file
from report_generator import generate_reports

SAMPLES = os.path.join(PROJECT_FOLDER, "sample_logs")


def sample_path(name):
    return os.path.join(SAMPLES, name)


def run_sample(name, settings=None):
    return analyze(read_log_file(sample_path(name), year=2026), settings)


def read_text(path):
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def find_row(rows, ip):
    for row in rows:
        if row["ip"] == ip:
            return row
    return None


class LogReaderTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.folder)

    def write_file(self, name, text):
        path = os.path.join(self.folder, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        return path

    def test_normal_log_is_read(self):
        result = read_log_file(sample_path("normal_activity.log"), year=2026)
        self.assertEqual(result["error"], "")
        self.assertEqual(result["format"], "Linux auth log")
        self.assertEqual(len(result["entries"]), 24)
        self.assertEqual(result["skipped"], 0)

    def test_failed_and_success_lines_are_recognised(self):
        path = self.write_file(
            "one.log",
            "Dec 01 10:00:00 host sshd[1]: Failed password for invalid user bob from 8.8.4.4 port 22 ssh2\n"
            "Dec 01 10:00:05 host sshd[1]: Accepted password for alice from 10.1.1.1 port 22 ssh2\n",
        )
        entries = read_log_file(path, year=2026)["entries"]
        self.assertEqual(entries[0]["status"], "failed")
        self.assertEqual(entries[0]["user"], "bob")
        self.assertEqual(entries[0]["ip"], "8.8.4.4")
        self.assertEqual(entries[1]["status"], "success")
        self.assertEqual(entries[1]["user"], "alice")

    def test_malformed_lines_are_skipped(self):
        result = read_log_file(sample_path("auth_sample.log"), year=2026)
        self.assertEqual(result["error"], "")
        self.assertEqual(result["skipped"], 1)
        self.assertGreater(len(result["entries"]), 20)

    def test_file_with_only_garbage_gives_error(self):
        path = self.write_file("junk.log", "hello\nthis is not a log\n12345\n")
        result = read_log_file(path)
        self.assertNotEqual(result["error"], "")
        self.assertEqual(result["entries"], [])

    def test_impossible_date_is_skipped(self):
        path = self.write_file(
            "date.log",
            "Feb 31 10:00:00 host sshd[1]: Failed password for bob from 8.8.4.4 port 22 ssh2\n"
            "Dec 01 10:00:00 host sshd[1]: Failed password for bob from 8.8.4.4 port 22 ssh2\n",
        )
        result = read_log_file(path, year=2026)
        self.assertEqual(len(result["entries"]), 1)
        self.assertEqual(result["skipped"], 1)

    def test_missing_file(self):
        result = read_log_file(os.path.join(self.folder, "nope.log"))
        self.assertIn("not found", result["error"].lower())

    def test_empty_path(self):
        self.assertNotEqual(read_log_file("")["error"], "")

    def test_folder_instead_of_file(self):
        self.assertNotEqual(read_log_file(self.folder)["error"], "")

    def test_wrong_extension(self):
        path = self.write_file("data.exe", "Dec 01 10:00:00 host sshd[1]: hi\n")
        self.assertIn("Unsupported", read_log_file(path)["error"])

    def test_empty_file(self):
        path = self.write_file("empty.log", "")
        self.assertIn("empty", read_log_file(path)["error"].lower())

    def test_txt_extension_works(self):
        path = self.write_file(
            "auth.txt",
            "Dec 01 10:00:00 host sshd[1]: Failed password for bob from 8.8.4.4 port 22 ssh2\n",
        )
        result = read_log_file(path, year=2026)
        self.assertEqual(result["error"], "")
        self.assertEqual(len(result["entries"]), 1)

    def test_windows_csv_is_read(self):
        result = read_log_file(sample_path("windows_events.csv"))
        self.assertEqual(result["error"], "")
        self.assertEqual(result["format"], "Windows event CSV")
        statuses = [entry["status"] for entry in result["entries"]]
        self.assertEqual(statuses.count("failed"), 8)
        self.assertEqual(statuses.count("success"), 6)
        self.assertEqual(len(result["entries"]), 17)

    def test_windows_csv_bad_rows_are_skipped(self):
        path = self.write_file(
            "bad.csv",
            "TimeCreated,EventID,Account,SourceIP,Message\n"
            "2026-12-01 10:00:00,4625,bob,8.8.4.4,failed\n"
            "not a date,4625,bob,8.8.4.4,failed\n"
            "2026-12-01 10:00:05,,bob,8.8.4.4,missing id\n"
            "2026-12-01 10:00:10,4624,bob,8.8.4.4\n",
        )
        result = read_log_file(path)
        self.assertEqual(result["error"], "")
        self.assertEqual(len(result["entries"]), 2)
        self.assertEqual(result["skipped"], 2)

    def test_find_ip_ignores_invalid_addresses(self):
        self.assertEqual(find_ip("from 999.1.1.1 then 10.0.0.2"), "10.0.0.2")
        self.assertEqual(find_ip("no address here"), "")


class DetectorHelperTests(unittest.TestCase):
    def test_ip_kind(self):
        self.assertEqual(ip_kind("192.168.1.10"), "private")
        self.assertEqual(ip_kind("10.0.0.1"), "private")
        self.assertEqual(ip_kind("172.16.5.5"), "private")
        self.assertEqual(ip_kind("8.8.8.8"), "public")
        self.assertEqual(ip_kind("203.0.113.45"), "public")
        self.assertEqual(ip_kind("not an ip"), "unknown")

    def test_unusual_hour(self):
        self.assertTrue(is_unusual_hour(3, DEFAULT_SETTINGS))
        self.assertTrue(is_unusual_hour(0, DEFAULT_SETTINGS))
        self.assertFalse(is_unusual_hour(5, DEFAULT_SETTINGS))
        self.assertFalse(is_unusual_hour(14, DEFAULT_SETTINGS))

    def test_unusual_hour_wrapping_range(self):
        settings = {"night_start": 22, "night_end": 6}
        self.assertTrue(is_unusual_hour(23, settings))
        self.assertTrue(is_unusual_hour(2, settings))
        self.assertFalse(is_unusual_hour(12, settings))

    def test_risk_levels(self):
        self.assertEqual(risk_level(0), "None")
        self.assertEqual(risk_level(1), "Low")
        self.assertEqual(risk_level(30), "Low")
        self.assertEqual(risk_level(31), "Medium")
        self.assertEqual(risk_level(60), "Medium")
        self.assertEqual(risk_level(61), "High")
        self.assertEqual(risk_level(100), "High")


class NormalActivityTests(unittest.TestCase):
    def test_normal_log_is_not_flagged(self):
        results = run_sample("normal_activity.log")
        self.assertEqual(results["suspicious_ips"], [])
        self.assertEqual(results["brute_force"], [])
        self.assertEqual(results["incidents"], [])
        self.assertIn(results["overall"]["level"], ["None", "Low"])

    def test_normal_log_statistics(self):
        stats = run_sample("normal_activity.log")["statistics"]
        self.assertEqual(stats["failed_logins"], 3)
        self.assertEqual(stats["successful_logins"], 7)
        self.assertEqual(stats["private_ips"], stats["unique_ips"])
        self.assertEqual(stats["public_ips"], 0)

    def test_few_typos_are_not_an_attack(self):
        results = run_sample("auth_sample.log")
        attackers = set(item["ip"] for item in results["brute_force"])
        self.assertEqual(attackers, {"203.0.113.9"})
        self.assertEqual(results["login_patterns"], [])
        for ip in ["192.168.1.50", "192.168.1.61", "10.0.0.8"]:
            self.assertIsNotNone(find_row(results["ip_ranking"], ip))
            self.assertEqual(find_row(results["ip_ranking"], ip)["risk_score"], 0)


class FailedLoginTests(unittest.TestCase):
    def test_failed_by_ip_and_user(self):
        results = run_sample("suspicious_activity.log")
        attacker = find_row(results["failed_by_ip"], "203.0.113.45")
        self.assertIsNotNone(attacker)
        self.assertTrue(attacker["flagged"])
        names = [row["user"] for row in results["flagged_accounts"]]
        self.assertIn("root", names)
        self.assertIn("guest", names)
        self.assertNotIn("admin", names)
        self.assertNotIn("bob", names)

    def test_threshold_is_configurable(self):
        low = run_sample("suspicious_activity.log", {"threshold": 2})
        high = run_sample("suspicious_activity.log", {"threshold": 500})
        self.assertGreater(len(low["incidents"]), len(high["incidents"]))
        self.assertEqual(high["incidents"], [])
        self.assertEqual(high["suspicious_ips"], [])
        self.assertEqual(low["settings"]["threshold"], 2)


class BruteForceTests(unittest.TestCase):
    def setUp(self):
        self.results = run_sample("suspicious_activity.log")

    def types_for(self, ip):
        return [item["type"] for item in self.results["incidents"] if item["ip"] == ip]

    def test_rapid_failures_detected(self):
        self.assertIn("rapid_failures", self.types_for("203.0.113.45"))

    def test_username_spraying_detected(self):
        self.assertIn("username_spraying", self.types_for("203.0.113.45"))
        self.assertIn("username_spraying", self.types_for("192.0.2.88"))

    def test_account_hammering_detected(self):
        self.assertIn("account_hammering", self.types_for("203.0.113.45"))

    def test_slow_attempts_are_not_rapid_failures(self):
        self.assertNotIn("rapid_failures", self.types_for("198.51.100.23"))
        self.assertNotIn("rapid_failures", self.types_for("192.0.2.88"))

    def test_internal_typos_are_not_brute_force(self):
        for ip in ["10.0.0.15", "10.0.0.30", "192.168.1.44", "192.168.1.20"]:
            self.assertEqual(self.types_for(ip), [])

    def test_brute_force_list_matches_incidents(self):
        for item in self.results["brute_force"]:
            self.assertIn(item["type"], ["rapid_failures", "username_spraying", "account_hammering"])
        self.assertEqual(
            self.results["statistics"]["brute_force_incidents"], len(self.results["brute_force"])
        )

    def test_window_setting_matters(self):
        wide = run_sample("suspicious_activity.log", {"window_minutes": 60})
        wide_types = [i["type"] for i in wide["incidents"] if i["ip"] == "192.0.2.88"]
        self.assertIn("rapid_failures", wide_types)


class SuspiciousIPTests(unittest.TestCase):
    def setUp(self):
        self.results = run_sample("suspicious_activity.log")

    def test_attacker_is_high_risk(self):
        row = find_row(self.results["suspicious_ips"], "203.0.113.45")
        self.assertIsNotNone(row)
        self.assertEqual(row["risk_level"], "High")
        self.assertEqual(row["risk_score"], 100)
        self.assertEqual(row["kind"], "public")
        self.assertGreater(len(row["reasons"]), 3)

    def test_spraying_ip_is_medium(self):
        row = find_row(self.results["suspicious_ips"], "192.0.2.88")
        self.assertIsNotNone(row)
        self.assertEqual(row["risk_level"], "Medium")

    def test_slow_public_ip_is_medium_not_high(self):
        row = find_row(self.results["suspicious_ips"], "198.51.100.23")
        self.assertIsNotNone(row)
        self.assertEqual(row["risk_level"], "Medium")

    def test_internal_users_are_not_suspicious(self):
        flagged = [row["ip"] for row in self.results["suspicious_ips"]]
        for ip in ["10.0.0.5", "10.0.0.15", "10.0.0.30", "192.168.1.20", "192.168.1.44"]:
            self.assertNotIn(ip, flagged)

    def test_every_score_has_reasons(self):
        for row in self.results["ip_risks"]:
            self.assertGreater(len(row["reasons"]), 0)

    def test_ranking_is_sorted_by_activity(self):
        totals = [row["total"] for row in self.results["ip_ranking"]]
        self.assertEqual(totals, sorted(totals, reverse=True))
        self.assertEqual(self.results["ip_ranking"][0]["ip"], "203.0.113.45")

    def test_ip_counts(self):
        stats = self.results["statistics"]
        self.assertEqual(stats["unique_ips"], len(self.results["ip_ranking"]))
        self.assertEqual(stats["public_ips"] + stats["private_ips"], stats["unique_ips"])
        self.assertGreaterEqual(stats["public_ips"], 3)


class UnusualActivityTests(unittest.TestCase):
    def setUp(self):
        self.results = run_sample("suspicious_activity.log")

    def test_success_after_failures_detected(self):
        patterns = self.results["login_patterns"]
        self.assertEqual(len(patterns), 1)
        self.assertEqual(patterns[0]["ip"], "203.0.113.45")
        self.assertIn("admin", patterns[0]["users"])

    def test_success_after_few_failures_ignored(self):
        patterns = [item["ip"] for item in self.results["login_patterns"]]
        self.assertNotIn("10.0.0.15", patterns)

    def test_unusual_hours_found(self):
        hours = [int(item["time"][11:13]) for item in self.results["unusual_hours"]]
        self.assertGreater(len(hours), 0)
        for hour in hours:
            self.assertLess(hour, 5)

    def test_high_risk_includes_successful_compromise(self):
        activities = [item["activity"] for item in self.results["high_risk"]]
        self.assertIn("Successful login after failures", activities)

    def test_windows_csv_detects_attack(self):
        results = analyze(read_log_file(sample_path("windows_events.csv")))
        row = find_row(results["suspicious_ips"], "203.0.113.77")
        self.assertIsNotNone(row)
        self.assertEqual(len(results["login_patterns"]), 1)
        self.assertNotIn("192.168.1.61", [r["ip"] for r in results["suspicious_ips"]])


class TimelineAndSummaryTests(unittest.TestCase):
    def test_timeline_is_ordered_and_only_suspicious(self):
        results = run_sample("suspicious_activity.log")
        hours = [row["hour"] for row in results["timeline"]]
        self.assertEqual(hours, sorted(hours))
        self.assertGreater(len(hours), 0)
        allowed = [row["ip"] for row in results["suspicious_ips"]]
        for row in results["timeline"]:
            for ip in row["ips"]:
                self.assertIn(ip, allowed)

    def test_summary_mentions_key_facts(self):
        results = run_sample("suspicious_activity.log")
        text = " ".join(results["summary"])
        self.assertIn("203.0.113.45", text)
        self.assertIn("High", text)

    def test_summary_for_normal_log_is_calm(self):
        text = " ".join(run_sample("normal_activity.log")["summary"])
        self.assertNotIn("brute-force", text)
        self.assertNotIn("Suggested next steps", text)

    def test_overall_risk_levels(self):
        self.assertEqual(run_sample("suspicious_activity.log")["overall"]["level"], "High")


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp()
        self.results = run_sample("suspicious_activity.log")
        self.paths = generate_reports(self.results, os.path.join(self.folder, "out"))

    def tearDown(self):
        shutil.rmtree(self.folder)

    def test_three_files_created(self):
        self.assertEqual(len(self.paths), 3)
        extensions = sorted(os.path.splitext(path)[1] for path in self.paths)
        self.assertEqual(extensions, [".csv", ".json", ".txt"])
        for path in self.paths:
            self.assertTrue(os.path.getsize(path) > 0)

    def test_txt_report_content(self):
        text = read_text(self.paths[0])
        for expected in ["Total log entries", "Successful logins", "Failed logins",
                         "Unique IP addresses", "SUSPICIOUS IP ADDRESSES",
                         "POTENTIAL BRUTE-FORCE INCIDENTS", "HIGH-RISK ACTIVITIES",
                         "DETECTION CRITERIA", "203.0.113.45"]:
            self.assertIn(expected, text)

    def test_csv_report_content(self):
        with open(self.paths[1], encoding="utf-8", newline="") as handle:
            rows = list(csv.reader(handle))
        metrics = {row[0]: row[1] for row in rows if len(row) == 2}
        stats = self.results["statistics"]
        self.assertEqual(metrics["total_entries"], str(stats["total_entries"]))
        self.assertEqual(metrics["failed_logins"], str(stats["failed_logins"]))
        self.assertEqual(metrics["suspicious_ips"], str(stats["suspicious_ips"]))
        ip_rows = [row for row in rows if len(row) == 9 and row[0] == "203.0.113.45"]
        self.assertEqual(len(ip_rows), 1)
        self.assertEqual(ip_rows[0][6], "100")

    def test_json_report_content(self):
        with open(self.paths[2], encoding="utf-8") as handle:
            data = json.load(handle)
        self.assertEqual(data["statistics"]["total_entries"], self.results["statistics"]["total_entries"])
        self.assertEqual(data["overall"]["level"], "High")
        self.assertIn("generated_at", data)
        self.assertGreater(len(data["suspicious_ips"]), 0)

    def test_reports_for_normal_log(self):
        results = run_sample("normal_activity.log")
        paths = generate_reports(results, os.path.join(self.folder, "normal"))
        self.assertIn("None.", read_text(paths[0]))
        json.loads(read_text(paths[2]))


if __name__ == "__main__":
    unittest.main()

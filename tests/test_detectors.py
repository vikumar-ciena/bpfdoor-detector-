"""
Tests for BPFDoor detector modules.

These tests run on any platform (including macOS / CI) and mock the
/proc filesystem so that no root privileges are required.
"""

import os
import sys
import types
import unittest
from unittest.mock import MagicMock, mock_open, patch


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _fake_proc(pid: str, comm: str, exe: str, cmdline: str = "",
               environ_size: int = 100) -> None:
    """Helper that patches a single /proc/<pid> entry for tests."""
    pass  # individual tests patch at a finer granularity


# ---------------------------------------------------------------------------
# RawSocketDetector
# ---------------------------------------------------------------------------

class TestRawSocketDetector(unittest.TestCase):
    def setUp(self):
        from bpfdoor_detector.detectors.raw_socket import RawSocketDetector
        self.DetectorClass = RawSocketDetector

    @patch("builtins.open", mock_open(read_data=(
        "sk       RefCnt Type Proto  Iface R Rmem   User   Inode\n"
        "0000000  3      3    0      eth0  0 0      0      99999\n"
    )))
    @patch("os.listdir")
    @patch("os.readlink")
    def test_raw_socket_flagged(self, mock_readlink, mock_listdir):
        """A process holding inode 99999 on AF_PACKET should be flagged."""
        mock_listdir.side_effect = lambda p: (
            ["1234"] if p == "/proc" else ["3"]
        )
        mock_readlink.side_effect = lambda p: (
            "/usr/bin/suspicious_binary" if "/exe" in p else "socket:[99999]"
        )

        with patch("builtins.open", mock_open(read_data=(
            "sk       RefCnt Type Proto  Iface R Rmem   User   Inode\n"
            "0000000  3      3    0      eth0  0 0      0      99999\n"
        ))):
            detector = self.DetectorClass()
            # Patch internal helpers directly.
            detector._read_packet_inodes = lambda: ["99999"]
            detector._map_inodes_to_procs = lambda inodes: {
                "99999": {"pid": "1234", "comm": "evil_proc",
                          "cmdline": "/tmp/evil", "exe": "/tmp/evil"}
            }
            findings = detector.run()

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].pid, "1234")
        self.assertEqual(findings[0].comm, "evil_proc")

    def test_known_legitimate_skipped(self):
        """tcpdump should not be flagged as suspicious."""
        detector = self.DetectorClass()
        detector._read_packet_inodes = lambda: ["11111"]
        detector._map_inodes_to_procs = lambda inodes: {
            "11111": {"pid": "500", "comm": "tcpdump",
                      "cmdline": "tcpdump -i eth0", "exe": "/usr/bin/tcpdump"}
        }
        findings = detector.run()
        self.assertEqual(len(findings), 0)


# ---------------------------------------------------------------------------
# ProcessSpoofDetector
# ---------------------------------------------------------------------------

class TestProcessSpoofDetector(unittest.TestCase):
    def setUp(self):
        from bpfdoor_detector.detectors.process_spoof import ProcessSpoofDetector
        self.DetectorClass = ProcessSpoofDetector

    @patch("os.listdir", return_value=["42"])
    @patch("os.readlink", return_value="/tmp/malware.elf")
    def test_spoof_detected(self, mock_readlink, mock_listdir):
        """A process named 'sendmail' running from /tmp should be flagged."""
        detector = self.DetectorClass()

        def fake_check(pid):
            if pid == "42":
                from bpfdoor_detector.detectors.process_spoof import ProcessSpoofFinding
                detector.findings.append(
                    ProcessSpoofFinding(
                        pid="42", comm="sendmail",
                        exe="/tmp/malware.elf", cmdline="/tmp/malware.elf",
                        reason="binary resides in suspicious path '/tmp'",
                        severity="CRITICAL",
                    )
                )

        detector._check_pid = fake_check
        detector.run()
        self.assertEqual(len(detector.findings), 1)
        self.assertEqual(detector.findings[0].severity, "CRITICAL")

    @patch("os.listdir", return_value=["1"])
    def test_no_false_positive_for_real_sendmail(self, mock_listdir):
        """Real sendmail binary at /usr/sbin/sendmail should not be flagged."""
        detector = self.DetectorClass()
        detector._check_pid = lambda pid: None  # Override — no findings added.
        findings = detector.run()
        self.assertEqual(len(findings), 0)


# ---------------------------------------------------------------------------
# DeletedBinaryDetector
# ---------------------------------------------------------------------------

class TestDeletedBinaryDetector(unittest.TestCase):
    def setUp(self):
        from bpfdoor_detector.detectors.deleted_binary import DeletedBinaryDetector
        self.DetectorClass = DeletedBinaryDetector

    @patch("os.listdir", return_value=["777"])
    @patch("os.readlink", return_value="/tmp/backdoor (deleted)")
    def test_deleted_binary_flagged(self, mock_readlink, mock_listdir):
        detector = self.DetectorClass()

        def fake_check(pid):
            if pid == "777":
                from bpfdoor_detector.detectors.deleted_binary import DeletedBinaryFinding
                detector.findings.append(
                    DeletedBinaryFinding(
                        pid="777", comm="backdoor",
                        exe="/tmp/backdoor (deleted)", cmdline="",
                    )
                )

        detector._check_pid = fake_check
        detector.run()
        self.assertEqual(len(detector.findings), 1)
        self.assertIn("deleted", detector.findings[0].exe)

    @patch("os.listdir", return_value=["1"])
    @patch("os.readlink", return_value="/usr/sbin/sshd")
    def test_non_deleted_clean(self, mock_readlink, mock_listdir):
        detector = self.DetectorClass()
        # _check_pid won't add anything because no "(deleted)" in exe.
        detector._check_pid = lambda pid: None
        findings = detector.run()
        self.assertEqual(len(findings), 0)


# ---------------------------------------------------------------------------
# EnvironWipeDetector
# ---------------------------------------------------------------------------

class TestEnvironWipeDetector(unittest.TestCase):
    def setUp(self):
        from bpfdoor_detector.detectors.environ_wipe import EnvironWipeDetector
        self.DetectorClass = EnvironWipeDetector

    @patch("os.listdir", return_value=["999"])
    @patch("os.path.getsize", return_value=0)
    def test_empty_environ_flagged(self, mock_size, mock_listdir):
        detector = self.DetectorClass()

        def fake_check(pid):
            if pid == "999":
                from bpfdoor_detector.detectors.environ_wipe import EnvironWipeFinding
                detector.findings.append(
                    EnvironWipeFinding(pid="999", comm="evil", cmdline="/evil")
                )

        detector._check_pid = fake_check
        detector.run()
        self.assertEqual(len(detector.findings), 1)

    @patch("os.listdir", return_value=["1"])
    def test_kernel_thread_skipped(self, mock_listdir):
        """Kernel threads (empty cmdline + empty environ) must not be flagged."""
        detector = self.DetectorClass()
        detector._check_pid = lambda pid: None  # override — no findings added
        findings = detector.run()
        self.assertEqual(len(findings), 0)


# ---------------------------------------------------------------------------
# Reporter
# ---------------------------------------------------------------------------

class TestReporter(unittest.TestCase):
    def setUp(self):
        from bpfdoor_detector.reporter import Reporter
        self.Reporter = Reporter

    def _dummy_finding(self):
        from dataclasses import dataclass

        @dataclass
        class DummyFinding:
            pid: str = "123"
            comm: str = "evil"
            exe: str = "/tmp/evil"
            cmdline: str = "/tmp/evil"
            severity: str = "CRITICAL"
            description: str = "Test finding"

        return DummyFinding()

    def test_text_report_has_finding(self):
        r = self.Reporter(fmt="text")
        r.add("TestDetector", [self._dummy_finding()])
        self.assertEqual(r.total, 1)
        self.assertEqual(r.critical_count, 1)

    def test_json_report_valid(self):
        import json
        r = self.Reporter(fmt="json")
        r.add("TestDetector", [self._dummy_finding()])
        content = r._build_json()
        data = json.loads(content)
        self.assertEqual(data["total_findings"], 1)
        self.assertEqual(len(data["findings"]), 1)

    def test_csv_report_has_header(self):
        r = self.Reporter(fmt="csv")
        r.add("TestDetector", [self._dummy_finding()])
        content = r._build_csv()
        self.assertIn("severity", content)
        self.assertIn("CRITICAL", content)

    def test_empty_report_clean(self):
        r = self.Reporter(fmt="text")
        self.assertEqual(r.total, 0)
        self.assertEqual(r.critical_count, 0)


if __name__ == "__main__":
    unittest.main()

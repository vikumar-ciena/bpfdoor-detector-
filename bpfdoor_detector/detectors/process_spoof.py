"""
Detector: Process name spoofing.

BPFDoor renames itself (via prctl PR_SET_NAME) to mimic legitimate system
daemons such as sendmail, xinetd, auditd, or kworker.

Detection strategy:
  - For every running process, compare /proc/<pid>/comm (displayed name)
    against the basename of /proc/<pid>/exe (actual binary on disk).
  - Flag processes whose comm matches a known spoof target but whose
    binary lives in an unusual filesystem location.
"""

import os
import logging
from dataclasses import dataclass, field
from typing import List

logger = logging.getLogger(__name__)

# Names BPFDoor and similar implants are known to impersonate.
SPOOF_TARGET_NAMES = {
    "sendmail",
    "xinetd",
    "auditd",
    "syslogd",
    "kworker",
    "dbus-daemon",
    "pickup",
    "master",
    "qmgr",
    "sshd",
    "rsyslogd",
    "crond",
    "atd",
    "udevd",
    "systemd-udevd",
    "systemd-journal",
}

# Directories where legitimate system binaries reside.
LEGITIMATE_BINARY_DIRS = {
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
    "/usr/libexec",
    "/lib/systemd",
    "/usr/lib/systemd",
}

# Directories that are inherently suspicious for a running binary.
SUSPICIOUS_BINARY_DIRS = {"/tmp", "/dev/shm", "/var/tmp", "/run/user", "/proc"}


@dataclass
class ProcessSpoofFinding:
    pid: str
    comm: str
    exe: str
    cmdline: str
    reason: str
    severity: str = "HIGH"

    @property
    def description(self) -> str:
        return f"Process '{self.comm}' (pid={self.pid}): {self.reason}"


@dataclass
class ProcessSpoofDetector:
    findings: List[ProcessSpoofFinding] = field(default_factory=list)

    def run(self) -> List[ProcessSpoofFinding]:
        self.findings = []
        try:
            pids = [p for p in os.listdir("/proc") if p.isdigit()]
        except PermissionError:
            logger.warning("Cannot list /proc — run as root")
            return self.findings

        for pid in pids:
            self._check_pid(pid)
        return self.findings

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _check_pid(self, pid: str) -> None:
        try:
            comm = self._read(f"/proc/{pid}/comm").strip()
            exe = os.readlink(f"/proc/{pid}/exe")
            cmdline = self._read(f"/proc/{pid}/cmdline").replace("\x00", " ").strip()
        except (FileNotFoundError, PermissionError, OSError):
            return

        exe_basename = os.path.basename(exe.replace(" (deleted)", ""))
        exe_dir = os.path.dirname(exe.replace(" (deleted)", ""))

        # Rule 1: comm matches a known spoof target but binary is elsewhere.
        if comm in SPOOF_TARGET_NAMES and exe_basename != comm:
            self.findings.append(
                ProcessSpoofFinding(
                    pid=pid,
                    comm=comm,
                    exe=exe,
                    cmdline=cmdline,
                    reason=(
                        f"comm='{comm}' but actual binary is '{exe_basename}' at '{exe_dir}'"
                    ),
                )
            )
            return

        # Rule 2: Binary is located in a suspicious directory regardless of name.
        if any(exe_dir.startswith(d) for d in SUSPICIOUS_BINARY_DIRS):
            self.findings.append(
                ProcessSpoofFinding(
                    pid=pid,
                    comm=comm,
                    exe=exe,
                    cmdline=cmdline,
                    reason=f"binary resides in suspicious path '{exe_dir}'",
                    severity="CRITICAL",
                )
            )

    @staticmethod
    def _read(path: str) -> str:
        try:
            with open(path) as f:
                return f.read()
        except (FileNotFoundError, PermissionError, OSError):
            return ""

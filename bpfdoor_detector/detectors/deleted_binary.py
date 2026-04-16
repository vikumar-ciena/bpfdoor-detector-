"""
Detector: Processes running from deleted binaries.

BPFDoor (and many other implants) delete their binary from disk immediately
after execution so that the file cannot be recovered via standard tools.
The process continues running from the already-mapped memory pages, but
/proc/<pid>/exe will report the path with a " (deleted)" suffix.

Detection strategy:
  - Iterate /proc/<pid>/exe symlinks.
  - Flag any process whose resolved exe path contains "(deleted)".
  - Cross-reference with known system processes that legitimately show
    this state (e.g., during package upgrades) to reduce false positives.
"""

import os
import logging
from dataclasses import dataclass, field
from typing import List

logger = logging.getLogger(__name__)

# Short grace-list: long-running system processes that may briefly appear
# as "(deleted)" during in-place package upgrades. Extend as needed.
KNOWN_FP_COMMS = {"systemd", "NetworkManager", "sshd", "dbus-daemon"}


@dataclass
class DeletedBinaryFinding:
    pid: str
    comm: str
    exe: str
    cmdline: str
    severity: str = "CRITICAL"
    description: str = "Process is running from a deleted (unlinked) binary on disk"


@dataclass
class DeletedBinaryDetector:
    findings: List[DeletedBinaryFinding] = field(default_factory=list)

    def run(self) -> List[DeletedBinaryFinding]:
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
            exe = os.readlink(f"/proc/{pid}/exe")
        except (FileNotFoundError, PermissionError, OSError):
            return

        if "(deleted)" not in exe:
            return

        try:
            with open(f"/proc/{pid}/comm") as f:
                comm = f.read().strip()
        except (FileNotFoundError, PermissionError):
            comm = "unknown"

        if comm in KNOWN_FP_COMMS:
            logger.debug(
                "Skipping known-FP comm '%s' (pid=%s) with deleted exe", comm, pid
            )
            return

        try:
            with open(f"/proc/{pid}/cmdline") as f:
                cmdline = f.read().replace("\x00", " ").strip()
        except (FileNotFoundError, PermissionError):
            cmdline = ""

        self.findings.append(
            DeletedBinaryFinding(pid=pid, comm=comm, exe=exe, cmdline=cmdline)
        )

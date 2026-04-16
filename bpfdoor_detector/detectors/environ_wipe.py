"""
Detector: Wiped environment variables.

BPFDoor zeroes out its own /proc/self/environ to hide command-line context
from administrators inspecting running processes. A process with a completely
empty environment is highly anomalous for any legitimate daemon.

Detection strategy:
  - Check the size of /proc/<pid>/environ for every running process.
  - Flag processes where the file exists but is zero bytes.
  - Cross-reference against a short whitelist of daemons that are launched
    without environment variables in certain minimal init environments.
"""

import os
import logging
from dataclasses import dataclass, field
from typing import List

logger = logging.getLogger(__name__)

# Minimal-init or kernel-thread processes that legitimately have no environ.
KNOWN_NO_ENVIRON_COMMS = {
    "kthreadd",
    "ksoftirqd",
    "kworker",
    "migration",
    "rcu_sched",
    "rcu_bh",
    "watchdog",
    "cpuhp",
    "kdevtmpfs",
    "netns",
    "khungtaskd",
    "oom_reaper",
    "writeback",
    "kcompactd",
    "ksmd",
    "khugepaged",
    "kintegrityd",
    "bioset",
    "blkcg_punt_bio",
}


@dataclass
class EnvironWipeFinding:
    pid: str
    comm: str
    cmdline: str
    severity: str = "HIGH"
    description: str = "Process has an empty /proc/environ (possible self-wipe)"


@dataclass
class EnvironWipeDetector:
    findings: List[EnvironWipeFinding] = field(default_factory=list)

    def run(self) -> List[EnvironWipeFinding]:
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
        environ_path = f"/proc/{pid}/environ"
        try:
            size = os.path.getsize(environ_path)
        except (FileNotFoundError, PermissionError, OSError):
            return

        if size != 0:
            return

        try:
            with open(f"/proc/{pid}/comm") as f:
                comm = f.read().strip()
        except (FileNotFoundError, PermissionError):
            comm = "unknown"

        # Kernel threads always have empty environ — skip them.
        if comm in KNOWN_NO_ENVIRON_COMMS or comm.startswith("kworker/"):
            return

        try:
            with open(f"/proc/{pid}/cmdline") as f:
                cmdline = f.read().replace("\x00", " ").strip()
        except (FileNotFoundError, PermissionError):
            cmdline = ""

        # Kernel threads have no cmdline either — skip.
        if not cmdline:
            return

        self.findings.append(
            EnvironWipeFinding(pid=pid, comm=comm, cmdline=cmdline)
        )

"""
Detector: AF_PACKET raw socket usage.

BPFDoor opens a raw AF_PACKET socket and attaches a BPF filter via
SO_ATTACH_FILTER. This makes it invisible to netstat/ss while still
inspecting all incoming traffic at the kernel level.

Detection strategy:
  - Parse /proc/net/packet to list all active AF_PACKET sockets (inodes).
  - Walk /proc/<pid>/fd to map each inode back to its owning process.
  - Flag any process that is not a known-legitimate user of raw sockets.
"""

import os
import logging
from dataclasses import dataclass, field
from typing import List

logger = logging.getLogger(__name__)

# Legitimate system processes that are expected to use AF_PACKET sockets.
KNOWN_LEGITIMATE_USERS = {
    "dhclient",
    "dhcpcd",
    "tcpdump",
    "wireshark",
    "dumpcap",
    "NetworkManager",
    "wpa_supplicant",
    "avahi-daemon",
}


@dataclass
class RawSocketFinding:
    pid: str
    comm: str
    cmdline: str
    inode: str
    exe: str = ""
    severity: str = "HIGH"
    description: str = "Process holds an AF_PACKET raw socket (BPF filter vector)"


@dataclass
class RawSocketDetector:
    findings: List[RawSocketFinding] = field(default_factory=list)

    def run(self) -> List[RawSocketFinding]:
        """Scan /proc/net/packet and attribute each socket to a process."""
        self.findings = []
        inodes = self._read_packet_inodes()
        if not inodes:
            return self.findings

        inode_to_proc = self._map_inodes_to_procs(inodes)
        for inode, proc_info in inode_to_proc.items():
            comm = proc_info.get("comm", "")
            if comm in KNOWN_LEGITIMATE_USERS:
                logger.debug("Skipping known-legitimate process: %s (pid=%s)", comm, proc_info.get("pid"))
                continue
            self.findings.append(
                RawSocketFinding(
                    pid=proc_info.get("pid", "?"),
                    comm=comm,
                    cmdline=proc_info.get("cmdline", ""),
                    inode=inode,
                    exe=proc_info.get("exe", ""),
                )
            )
        return self.findings

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _read_packet_inodes(self) -> List[str]:
        """Return a list of socket inodes from /proc/net/packet."""
        inodes: List[str] = []
        try:
            with open("/proc/net/packet", "r") as fh:
                lines = fh.readlines()[1:]  # skip header line
            for line in lines:
                parts = line.split()
                # Column 9 (0-indexed: 8) is the inode number.
                if len(parts) >= 9:
                    inodes.append(parts[8])
        except FileNotFoundError:
            logger.warning("/proc/net/packet not found — not running on Linux?")
        except PermissionError:
            logger.warning("Permission denied reading /proc/net/packet — run as root")
        return inodes

    def _map_inodes_to_procs(self, inodes: List[str]) -> dict:
        """Walk /proc/<pid>/fd to match inodes to their owning processes."""
        inode_set = set(inodes)
        mapping: dict = {}

        try:
            pids = [p for p in os.listdir("/proc") if p.isdigit()]
        except PermissionError:
            logger.warning("Cannot list /proc — run as root")
            return mapping

        for pid in pids:
            fd_dir = f"/proc/{pid}/fd"
            try:
                fds = os.listdir(fd_dir)
            except (PermissionError, FileNotFoundError):
                continue

            for fd in fds:
                try:
                    link = os.readlink(f"{fd_dir}/{fd}")
                except (PermissionError, FileNotFoundError, OSError):
                    continue

                # socket:[<inode>]
                if link.startswith("socket:["):
                    inode = link[8:-1]
                    if inode in inode_set and inode not in mapping:
                        mapping[inode] = self._proc_info(pid)
        return mapping

    @staticmethod
    def _proc_info(pid: str) -> dict:
        info: dict = {"pid": pid, "comm": "", "cmdline": "", "exe": ""}
        try:
            with open(f"/proc/{pid}/comm") as f:
                info["comm"] = f.read().strip()
        except (FileNotFoundError, PermissionError):
            pass
        try:
            with open(f"/proc/{pid}/cmdline") as f:
                info["cmdline"] = f.read().replace("\x00", " ").strip()
        except (FileNotFoundError, PermissionError):
            pass
        try:
            info["exe"] = os.readlink(f"/proc/{pid}/exe")
        except (FileNotFoundError, PermissionError, OSError):
            pass
        return info

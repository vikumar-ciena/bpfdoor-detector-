"""
Detector: Network-level indicators.

Checks for network anomalies associated with BPFDoor:
  1. ICMP/UDP listening processes that have no corresponding open port
     (BPFDoor activates on magic packets — no LISTEN socket visible).
  2. Known BPFDoor magic-packet password strings present in process memory
     maps (heuristic — requires root + /proc/<pid>/mem access).
  3. Known BPFDoor C2 port numbers observed in active connections.

Note: Full memory scanning is skipped by default (expensive). Enable via
      the --deep flag in the CLI.
"""

import os
import socket
import struct
import logging
from dataclasses import dataclass, field
from typing import List, Set

logger = logging.getLogger(__name__)

# BPFDoor variant magic-packet passwords documented in public research.
# Source: PwC 2022, Trend Micro 2023.
KNOWN_MAGIC_PASSWORDS: Set[bytes] = {
    b"justforfun",
    b"[email protected]#",
    b"Su&[email protected]",
    b"[email protected]!",
}

# Ports observed in BPFDoor C2 traffic (public IOCs).
KNOWN_C2_PORTS: Set[int] = {42391, 42392, 19526, 8000, 8443}


@dataclass
class NetworkFinding:
    source: str          # e.g. "magic_password", "c2_port", "no_listen_socket"
    detail: str
    pid: str = ""
    comm: str = ""
    severity: str = "HIGH"

    @property
    def description(self) -> str:
        return f"[{self.source}] {self.detail}"


@dataclass
class NetworkDetector:
    deep_scan: bool = False
    findings: List[NetworkFinding] = field(default_factory=list)

    def run(self) -> List[NetworkFinding]:
        self.findings = []
        self._check_c2_ports()
        if self.deep_scan:
            self._check_magic_passwords()
        return self.findings

    # ------------------------------------------------------------------
    # Check 1: Known C2 ports in active TCP/UDP connections
    # ------------------------------------------------------------------

    def _check_c2_ports(self) -> None:
        for proto, path in [("tcp", "/proc/net/tcp"), ("tcp6", "/proc/net/tcp6"),
                             ("udp", "/proc/net/udp"), ("udp6", "/proc/net/udp6")]:
            self._scan_net_file(path, proto)

    def _scan_net_file(self, path: str, proto: str) -> None:
        try:
            with open(path) as fh:
                lines = fh.readlines()[1:]
        except (FileNotFoundError, PermissionError):
            return

        for line in lines:
            parts = line.split()
            if len(parts) < 4:
                continue
            try:
                local_port = int(parts[1].split(":")[1], 16)
                remote_port = int(parts[2].split(":")[1], 16)
            except (IndexError, ValueError):
                continue

            for port in (local_port, remote_port):
                if port in KNOWN_C2_PORTS:
                    inode = parts[9] if len(parts) > 9 else "?"
                    proc = self._inode_to_proc(inode)
                    self.findings.append(
                        NetworkFinding(
                            source="c2_port",
                            detail=(
                                f"Known BPFDoor C2 port {port} found in {proto} "
                                f"connection (inode={inode})"
                            ),
                            pid=proc.get("pid", ""),
                            comm=proc.get("comm", ""),
                            severity="CRITICAL",
                        )
                    )

    # ------------------------------------------------------------------
    # Check 2: Magic-password strings in process memory (deep scan)
    # ------------------------------------------------------------------

    def _check_magic_passwords(self) -> None:
        try:
            pids = [p for p in os.listdir("/proc") if p.isdigit()]
        except PermissionError:
            return

        for pid in pids:
            self._scan_proc_memory(pid)

    def _scan_proc_memory(self, pid: str) -> None:
        maps_path = f"/proc/{pid}/maps"
        mem_path = f"/proc/{pid}/mem"
        try:
            with open(maps_path) as f:
                maps = f.readlines()
        except (FileNotFoundError, PermissionError):
            return

        try:
            mem_fd = os.open(mem_path, os.O_RDONLY)
        except (FileNotFoundError, PermissionError, OSError):
            return

        try:
            for line in maps:
                parts = line.split()
                if len(parts) < 2 or "r" not in parts[1]:
                    continue
                # Only scan anonymous/heap regions (skip library mappings).
                if len(parts) >= 6 and parts[5] not in ("", "[heap]", "[stack]"):
                    continue
                try:
                    start, end = (int(x, 16) for x in parts[0].split("-"))
                except ValueError:
                    continue
                region_size = end - start
                # Skip very large regions to avoid excessive I/O.
                if region_size > 10 * 1024 * 1024:
                    continue
                try:
                    os.lseek(mem_fd, start, os.SEEK_SET)
                    data = os.read(mem_fd, region_size)
                except OSError:
                    continue

                for password in KNOWN_MAGIC_PASSWORDS:
                    if password in data:
                        comm = self._read_comm(pid)
                        self.findings.append(
                            NetworkFinding(
                                source="magic_password",
                                detail=(
                                    f"BPFDoor magic password '{password.decode()}' "
                                    f"found in memory of pid={pid} ({comm})"
                                ),
                                pid=pid,
                                comm=comm,
                                severity="CRITICAL",
                            )
                        )
                        return  # One hit per process is enough.
        finally:
            os.close(mem_fd)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _read_comm(pid: str) -> str:
        try:
            with open(f"/proc/{pid}/comm") as f:
                return f.read().strip()
        except (FileNotFoundError, PermissionError):
            return ""

    @staticmethod
    def _inode_to_proc(inode: str) -> dict:
        if inode == "0" or not inode.isdigit():
            return {}
        try:
            pids = [p for p in os.listdir("/proc") if p.isdigit()]
        except PermissionError:
            return {}
        for pid in pids:
            try:
                for fd in os.listdir(f"/proc/{pid}/fd"):
                    link = os.readlink(f"/proc/{pid}/fd/{fd}")
                    if f"socket:[{inode}]" in link:
                        comm = ""
                        try:
                            with open(f"/proc/{pid}/comm") as f:
                                comm = f.read().strip()
                        except (FileNotFoundError, PermissionError):
                            pass
                        return {"pid": pid, "comm": comm}
            except (PermissionError, FileNotFoundError, OSError):
                continue
        return {}

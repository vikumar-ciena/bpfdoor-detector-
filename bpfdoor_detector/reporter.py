"""
Output reporter — formats and prints detection findings to stdout or a file.

Supports three output formats:
  - text   : human-readable coloured console output (default)
  - json   : machine-readable JSON (one object per finding)
  - csv    : comma-separated values suitable for SIEM ingestion
"""

import json
import csv
import io
import sys
import dataclasses
from datetime import datetime, timezone
from typing import Any, List

# ANSI colour codes (disabled automatically when stdout is not a TTY).
_COLOURS = {
    "CRITICAL": "\033[1;31m",  # bold red
    "HIGH":     "\033[0;31m",  # red
    "MEDIUM":   "\033[0;33m",  # yellow
    "LOW":      "\033[0;36m",  # cyan
    "RESET":    "\033[0m",
    "HEADER":   "\033[1;37m",  # bold white
    "DIM":      "\033[2m",
}

_NO_COLOUR = {k: "" for k in _COLOURS}


def _colours(stream=sys.stdout) -> dict:
    return _COLOURS if hasattr(stream, "isatty") and stream.isatty() else _NO_COLOUR


class Reporter:
    """Aggregates findings from all detectors and renders a report."""

    FINDING_FIELDS = ("pid", "comm", "exe", "cmdline", "severity", "description")

    def __init__(self, fmt: str = "text", output_path: str | None = None):
        if fmt not in ("text", "json", "csv"):
            raise ValueError(f"Unsupported format '{fmt}'. Choose: text, json, csv")
        self.fmt = fmt
        self.output_path = output_path
        self.scan_time = datetime.now(timezone.utc).isoformat()
        self._all_findings: List[dict] = []

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def add(self, detector_name: str, findings: list) -> None:
        """Register findings from a single detector."""
        for f in findings:
            entry = {"detector": detector_name, "scan_time": self.scan_time}
            entry.update(self._to_dict(f))
            self._all_findings.append(entry)

    def render(self) -> None:
        """Write the final report to stdout or a file."""
        content = self._build_content()
        if self.output_path:
            with open(self.output_path, "w") as fh:
                fh.write(content)
            print(f"\nReport written to: {self.output_path}")
        else:
            print(content)

    @property
    def total(self) -> int:
        return len(self._all_findings)

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self._all_findings if f.get("severity") == "CRITICAL")

    # ------------------------------------------------------------------
    # Format builders
    # ------------------------------------------------------------------

    def _build_content(self) -> str:
        if self.fmt == "json":
            return self._build_json()
        if self.fmt == "csv":
            return self._build_csv()
        return self._build_text()

    def _build_text(self) -> str:
        c = _colours()
        lines: List[str] = []

        lines.append(
            f"\n{c['HEADER']}{'='*60}{c['RESET']}"
        )
        lines.append(
            f"{c['HEADER']}  BPFDoor Detection Report  —  {self.scan_time}{c['RESET']}"
        )
        lines.append(f"{c['HEADER']}{'='*60}{c['RESET']}")

        if not self._all_findings:
            lines.append(f"\n{c['DIM']}No suspicious indicators found.{c['RESET']}\n")
            return "\n".join(lines)

        by_detector: dict = {}
        for f in self._all_findings:
            by_detector.setdefault(f["detector"], []).append(f)

        for det, flist in by_detector.items():
            lines.append(f"\n{c['HEADER']}[{det}]{c['RESET']}  ({len(flist)} finding(s))")
            lines.append(f"{c['DIM']}{'-'*50}{c['RESET']}")
            for f in flist:
                sev = f.get("severity", "HIGH")
                col = c.get(sev, c["HIGH"])
                lines.append(f"  {col}[{sev}]{c['RESET']}  {f.get('description', '')}")
                if f.get("pid"):
                    lines.append(f"           PID     : {f['pid']}")
                if f.get("comm"):
                    lines.append(f"           Process : {f['comm']}")
                if f.get("exe"):
                    lines.append(f"           Binary  : {f['exe']}")
                if f.get("cmdline"):
                    lines.append(f"           CmdLine : {f['cmdline'][:120]}")
                lines.append("")

        lines.append(f"{c['HEADER']}{'='*60}{c['RESET']}")
        lines.append(
            f"  Total findings : {self.total}  |  "
            f"Critical : {self.critical_count}"
        )
        lines.append(f"{c['HEADER']}{'='*60}{c['RESET']}\n")
        return "\n".join(lines)

    def _build_json(self) -> str:
        report = {
            "scan_time": self.scan_time,
            "total_findings": self.total,
            "critical_findings": self.critical_count,
            "findings": self._all_findings,
        }
        return json.dumps(report, indent=2)

    def _build_csv(self) -> str:
        buf = io.StringIO()
        fieldnames = ["scan_time", "detector", "severity", "pid", "comm",
                      "exe", "cmdline", "description"]
        writer = csv.DictWriter(buf, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for f in self._all_findings:
            row = {k: f.get(k, "") for k in fieldnames}
            writer.writerow(row)
        return buf.getvalue()

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _to_dict(obj: Any) -> dict:
        if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
            d = dataclasses.asdict(obj)
            # Include computed properties (e.g. 'description') if present.
            for attr in ("description",):
                if hasattr(obj, attr) and attr not in d:
                    d[attr] = getattr(obj, attr)
            return d
        if hasattr(obj, "__dict__"):
            return vars(obj)
        return {"raw": str(obj)}

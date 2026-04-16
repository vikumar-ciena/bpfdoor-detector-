"""
CLI entry point for bpfdoor-detector.

Usage:
  sudo python -m bpfdoor_detector [OPTIONS]

Options:
  --format   text|json|csv          Output format (default: text)
  --output   PATH                   Write report to file instead of stdout
  --deep                            Enable memory scanning for magic passwords
  --detectors raw,spoof,deleted,    Comma-separated list of detectors to run
             environ,network        (default: all)
  --log-level DEBUG|INFO|WARNING    Logging verbosity (default: WARNING)
  --version                         Show version and exit
"""

import argparse
import logging
import os
import sys

from . import __version__
from .detectors import (
    RawSocketDetector,
    ProcessSpoofDetector,
    DeletedBinaryDetector,
    EnvironWipeDetector,
    NetworkDetector,
)
from .reporter import Reporter

ALL_DETECTORS = {"raw", "spoof", "deleted", "environ", "network"}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bpfdoor-detector",
        description=(
            "BPFDoor Detection Tool — scans the running system for indicators "
            "of the BPFDoor Linux backdoor."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--format",
        choices=["text", "json", "csv"],
        default="text",
        help="Output format (default: text)",
    )
    parser.add_argument(
        "--output",
        metavar="PATH",
        default=None,
        help="Write report to this file instead of stdout",
    )
    parser.add_argument(
        "--deep",
        action="store_true",
        default=False,
        help="Enable process-memory scanning for magic-password strings (slow, requires root)",
    )
    parser.add_argument(
        "--detectors",
        metavar="LIST",
        default=",".join(sorted(ALL_DETECTORS)),
        help=(
            "Comma-separated detectors to run: raw, spoof, deleted, environ, network "
            f"(default: all)"
        ),
    )
    parser.add_argument(
        "--log-level",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        default="WARNING",
        help="Logging verbosity (default: WARNING)",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main(argv: list | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(levelname)s  %(name)s  %(message)s",
    )

    # Warn (not hard-fail) when not running as root — some checks will be incomplete.
    if os.geteuid() != 0:
        print(
            "[WARNING] Not running as root. Some detectors require elevated privileges "
            "and may return incomplete results.\n",
            file=sys.stderr,
        )

    requested = {d.strip().lower() for d in args.detectors.split(",")}
    unknown = requested - ALL_DETECTORS
    if unknown:
        parser.error(f"Unknown detector(s): {', '.join(sorted(unknown))}")

    reporter = Reporter(fmt=args.format, output_path=args.output)

    # ------------------------------------------------------------------ #
    #  Run selected detectors                                              #
    # ------------------------------------------------------------------ #

    if "raw" in requested:
        _run(reporter, "RawSocketDetector", RawSocketDetector())

    if "spoof" in requested:
        _run(reporter, "ProcessSpoofDetector", ProcessSpoofDetector())

    if "deleted" in requested:
        _run(reporter, "DeletedBinaryDetector", DeletedBinaryDetector())

    if "environ" in requested:
        _run(reporter, "EnvironWipeDetector", EnvironWipeDetector())

    if "network" in requested:
        detector = NetworkDetector(deep_scan=args.deep)
        _run(reporter, "NetworkDetector", detector)

    reporter.render()

    # Exit 1 if any critical findings, 2 if non-critical findings, 0 if clean.
    if reporter.critical_count > 0:
        return 1
    if reporter.total > 0:
        return 2
    return 0


def _run(reporter: Reporter, name: str, detector) -> None:
    logging.getLogger(__name__).info("Running %s …", name)
    try:
        findings = detector.run()
        reporter.add(name, findings)
    except Exception as exc:  # noqa: BLE001
        logging.getLogger(__name__).error("%s failed: %s", name, exc)


if __name__ == "__main__":
    sys.exit(main())

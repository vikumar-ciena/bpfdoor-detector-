"""Detection modules for BPFDoor indicators."""

from .raw_socket import RawSocketDetector
from .process_spoof import ProcessSpoofDetector
from .deleted_binary import DeletedBinaryDetector
from .environ_wipe import EnvironWipeDetector
from .network import NetworkDetector

__all__ = [
    "RawSocketDetector",
    "ProcessSpoofDetector",
    "DeletedBinaryDetector",
    "EnvironWipeDetector",
    "NetworkDetector",
]

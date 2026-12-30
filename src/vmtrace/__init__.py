"""VMTrace v1: capture package format for trace-driven VM lifting.

This package implements the manifest validation, the binary record codec and
the package-level validation rules from ``docs/vmtrace-v1.md``.  It uses only
the Python standard library.
"""

from .errors import (
    ConsistencyError,
    ManifestError,
    PackageError,
    ReplayError,
    ReplayUnsupported,
    TraceFormatError,
    VmtraceError,
)
from .builder import build_trace_bytes, write_package
from .manifest import (
    load_json_strict,
    load_manifest,
    resolve_package_file,
    validate_manifest,
)
from .package import CapturePackage, CaptureStats
from .replay import (
    ReplayReport,
    ReplayThreadReport,
    execute_insn,
    replay_package,
    replay_thread,
)
from .records import (
    End,
    Gap,
    Insn,
    Marker,
    MemAccess,
    ThreadExit,
    ThreadStart,
    Timestamp,
    TraceHeader,
    UnknownRecord,
    decode_record,
    encode_record,
    encode_stream,
    iter_record_payloads,
    parse_records,
)
from .registers import (
    FS_BASE_INDEX,
    GS_BASE_INDEX,
    REG_INDEX,
    REGS20,
    REGISTER_COUNT,
    RIP_INDEX,
    RFLAGS_INDEX,
)

__version__ = "0.1.0"

__all__ = [
    "CapturePackage",
    "CaptureStats",
    "ConsistencyError",
    "End",
    "Gap",
    "Insn",
    "ManifestError",
    "Marker",
    "MemAccess",
    "PackageError",
    "ReplayError",
    "ReplayReport",
    "ReplayThreadReport",
    "ReplayUnsupported",
    "ThreadExit",
    "ThreadStart",
    "Timestamp",
    "TraceFormatError",
    "TraceHeader",
    "UnknownRecord",
    "VmtraceError",
    "__version__",
    "build_trace_bytes",
    "write_package",
    "decode_record",
    "encode_record",
    "encode_stream",
    "iter_record_payloads",
    "parse_records",
    "execute_insn",
    "load_json_strict",
    "load_manifest",
    "resolve_package_file",
    "validate_manifest",
    "replay_package",
    "replay_thread",
    "REGS20",
    "REG_INDEX",
    "REGISTER_COUNT",
    "RIP_INDEX",
    "RFLAGS_INDEX",
    "FS_BASE_INDEX",
    "GS_BASE_INDEX",
]

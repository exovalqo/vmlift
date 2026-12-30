"""Exception types for the vmtrace package."""

from __future__ import annotations


class VmtraceError(Exception):
    """Base class for all expected VMTrace errors."""


class ManifestError(VmtraceError):
    """The manifest is missing or violates the schema."""


class PackageError(VmtraceError):
    """The package is missing files or fails package-level checks."""


class TraceFormatError(VmtraceError):
    """The binary record stream is malformed."""


class ConsistencyError(VmtraceError):
    """The trace is structurally readable but internally inconsistent."""


class ReplayError(VmtraceError):
    """Concrete replay failed against the trace."""


class ReplayUnsupported(ReplayError):
    """The replay engine does not model this instruction."""

    def __init__(self, message: str, *, pc: int = 0, insn_len: int = 0, data: bytes = b"") -> None:
        super().__init__(message)
        self.pc = pc
        self.insn_len = insn_len
        self.data = data

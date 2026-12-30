"""Dependency-free validation of ``manifest.json`` (VMTrace v1)."""

from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Any, Dict, List, Optional

from .errors import ManifestError

SCHEMA_ID = "vmtrace-manifest/1"
ADDRESS_RE = re.compile(r"^0x[0-9a-f]+$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
DATETIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$")
MAX_U32 = 0xFFFFFFFF
MAX_U64 = 0xFFFFFFFFFFFFFFFF

_TRACERS = ("dynamorio", "pin", "tinyinst", "frida-stalker", "custom")
_TIERS = ("A", "B")
_CLOCK_KINDS = ("qpc", "monotonic", "none")


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


class _Validator:
    def __init__(self) -> None:
        self.errors: List[str] = []

    def err(self, loc: str, msg: str) -> None:
        self.errors.append("%s: %s" % (loc, msg))

    def obj(self, value: Any, loc: str, required: tuple, allowed: tuple) -> bool:
        if not isinstance(value, dict):
            self.err(loc, "must be an object")
            return False
        for key in required:
            if key not in value:
                self.err(loc, "missing required field %r" % key)
        for key in value:
            if key not in allowed:
                self.err(loc, "unexpected field %r" % key)
        return True

    def string(self, value: Any, loc: str, *, nonempty: bool = False) -> bool:
        if not isinstance(value, str):
            self.err(loc, "must be a string")
            return False
        if nonempty and not value:
            self.err(loc, "must not be empty")
            return False
        return True

    def integer(self, value: Any, loc: str, minimum: Optional[int] = None, maximum: Optional[int] = None) -> bool:
        if not _is_int(value):
            self.err(loc, "must be an integer")
            return False
        if minimum is not None and value < minimum:
            self.err(loc, "must be >= %d" % minimum)
        if maximum is not None and value > maximum:
            self.err(loc, "must be <= %d" % maximum)
        return True

    def address(self, value: Any, loc: str) -> bool:
        if not isinstance(value, str) or not ADDRESS_RE.match(value):
            self.err(loc, "must be a lowercase hex address like '0x140000000'")
            return False
        if int(value, 16) > MAX_U64:
            self.err(loc, "address does not fit in 64 bits")
            return False
        return True

    def rel_path(self, value: Any, loc: str) -> bool:
        if not isinstance(value, str) or not value:
            self.err(loc, "must be a non-empty relative path string")
            return False
        if "\\" in value:
            self.err(loc, "must use '/' separators")
            return False
        if ":" in value:
            self.err(loc, "must be a relative package path without a drive or stream prefix")
            return False
        p = PurePosixPath(value)
        if p.is_absolute() or any(part in ("", ".", "..") for part in value.split("/")):
            self.err(loc, "must stay inside the package (no absolute path, empty, '.', or '..' segments)")
            return False
        return True


def validate_manifest(data: Any) -> None:
    """Raise :class:`ManifestError` if *data* is not a valid v1 manifest."""

    if not isinstance(data, dict):
        raise ManifestError("manifest.json: top-level value must be a JSON object")

    v = _Validator()
    required = ("schema", "trace", "arch", "os", "tier", "capture", "threads", "images")
    allowed = required + ("notes",)
    v.obj(data, "manifest", required, allowed)

    if "schema" in data and data["schema"] != SCHEMA_ID:
        v.err("schema", "must be %r" % SCHEMA_ID)
    if "arch" in data and data["arch"] != "x86_64":
        v.err("arch", "must be 'x86_64'")
    if "os" in data and data["os"] != "windows":
        v.err("os", "must be 'windows'")
    if "tier" in data and data["tier"] not in _TIERS:
        v.err("tier", "must be 'A' or 'B'")
    if "notes" in data:
        v.string(data["notes"], "notes")

    # -- trace ------------------------------------------------------------
    trace = data.get("trace")
    if "trace" in data and v.obj(
        trace,
        "trace",
        required=("file", "sha256", "encoding", "record_count", "insn_count"),
        allowed=("file", "sha256", "encoding", "record_count", "insn_count"),
    ):
        if "file" in trace:
            v.rel_path(trace["file"], "trace.file")
        if "sha256" in trace and (not isinstance(trace["sha256"], str) or not HEX64_RE.match(trace["sha256"])):
            v.err("trace.sha256", "must be 64 lowercase hex characters")
        if "encoding" in trace and trace["encoding"] != "vmtrace-bin/1":
            v.err("trace.encoding", "must be 'vmtrace-bin/1'")
        if "record_count" in trace:
            v.integer(trace["record_count"], "trace.record_count", minimum=0)
        if "insn_count" in trace:
            v.integer(trace["insn_count"], "trace.insn_count", minimum=0)

    # -- capture ----------------------------------------------------------
    capture = data.get("capture")
    cap_allowed = ("tracer", "tracer_version", "os_build", "started_at", "clock", "regions", "options", "dropped_insns")
    if "capture" in data and v.obj(
        capture,
        "capture",
        required=("tracer", "tracer_version", "started_at", "regions", "dropped_insns"),
        allowed=cap_allowed,
    ):
        if "tracer" in capture and capture["tracer"] not in _TRACERS:
            v.err("capture.tracer", "must be one of %s" % ", ".join(_TRACERS))
        if "tracer_version" in capture:
            v.string(capture["tracer_version"], "capture.tracer_version")
        if "os_build" in capture:
            v.string(capture["os_build"], "capture.os_build")
        if "started_at" in capture:
            started = capture["started_at"]
            if not isinstance(started, str) or not DATETIME_RE.match(started):
                v.err("capture.started_at", "must be an ISO-8601 date-time with timezone")
            else:
                try:
                    datetime.fromisoformat(started.replace("Z", "+00:00"))
                except ValueError:
                    v.err("capture.started_at", "is not a valid date-time")
        if "clock" in capture:
            clock = capture["clock"]
            if v.obj(clock, "capture.clock", required=("kind",), allowed=("kind", "frequency_hz")):
                if "kind" in clock and clock["kind"] not in _CLOCK_KINDS:
                    v.err("capture.clock.kind", "must be one of %s" % ", ".join(_CLOCK_KINDS))
                if "frequency_hz" in clock:
                    freq = clock["frequency_hz"]
                    if not _is_number(freq) or not (freq > 0):
                        v.err("capture.clock.frequency_hz", "must be a number greater than 0")
        regions = capture.get("regions")
        if "regions" in capture:
            if not isinstance(regions, list):
                v.err("capture.regions", "must be an array")
            else:
                for i, region in enumerate(regions):
                    loc = "capture.regions[%d]" % i
                    if not v.obj(region, loc, required=("name", "start", "end"), allowed=("name", "start", "end", "note")):
                        continue
                    if "name" in region:
                        v.string(region["name"], loc + ".name", nonempty=True)
                    ok_start = "start" in region and v.address(region["start"], loc + ".start")
                    ok_end = "end" in region and v.address(region["end"], loc + ".end")
                    if ok_start and ok_end and int(region["end"], 16) <= int(region["start"], 16):
                        v.err(loc, "end must be greater than start")
                    if "note" in region:
                        v.string(region["note"], loc + ".note")
        if "options" in capture and not isinstance(capture["options"], dict):
            v.err("capture.options", "must be an object")
        if "dropped_insns" in capture:
            v.integer(capture["dropped_insns"], "capture.dropped_insns", minimum=0)

    # -- images -----------------------------------------------------------
    image_ids: Dict[int, int] = {}
    images = data.get("images")
    if "images" in data:
        if not isinstance(images, list):
            v.err("images", "must be an array")
        else:
            for i, image in enumerate(images):
                loc = "images[%d]" % i
                if not v.obj(
                    image,
                    loc,
                    required=("id", "name", "base", "size"),
                    allowed=("id", "name", "guest_path", "base", "size", "sha256", "file"),
                ):
                    continue
                if "id" in image and v.integer(image["id"], loc + ".id", minimum=1):
                    if image["id"] in image_ids:
                        v.err(loc + ".id", "duplicate image id %d" % image["id"])
                    image_ids[image["id"]] = i
                if "name" in image:
                    v.string(image["name"], loc + ".name", nonempty=True)
                if "guest_path" in image:
                    v.string(image["guest_path"], loc + ".guest_path")
                if "base" in image:
                    v.address(image["base"], loc + ".base")
                if "size" in image:
                    v.integer(image["size"], loc + ".size", minimum=1)
                if "sha256" in image and (not isinstance(image["sha256"], str) or not HEX64_RE.match(image["sha256"])):
                    v.err(loc + ".sha256", "must be 64 lowercase hex characters")
                if "file" in image:
                    v.rel_path(image["file"], loc + ".file")

    # -- threads ----------------------------------------------------------
    thread_ids: Dict[int, int] = {}
    threads = data.get("threads")
    if "threads" in data:
        if not isinstance(threads, list):
            v.err("threads", "must be an array")
        elif not threads:
            v.err("threads", "must contain at least one thread")
        else:
            for i, thread in enumerate(threads):
                loc = "threads[%d]" % i
                if not v.obj(
                    thread,
                    loc,
                    required=("tid", "pid"),
                    allowed=("tid", "pid", "image_id", "exit_code", "start_insn"),
                ):
                    continue
                if "tid" in thread and v.integer(thread["tid"], loc + ".tid", minimum=1, maximum=MAX_U32):
                    if thread["tid"] in thread_ids:
                        v.err(loc + ".tid", "duplicate tid %d" % thread["tid"])
                    thread_ids[thread["tid"]] = i
                if "pid" in thread:
                    v.integer(thread["pid"], loc + ".pid", minimum=0, maximum=MAX_U32)
                if "image_id" in thread:
                    image_id = thread["image_id"]
                    if v.integer(image_id, loc + ".image_id", minimum=1):
                        if "images" in data and isinstance(images, list) and image_id not in image_ids:
                            v.err(loc + ".image_id", "references unknown image id %d" % image_id)
                if "exit_code" in thread and thread["exit_code"] is not None:
                    v.integer(thread["exit_code"], loc + ".exit_code", minimum=-0x80000000, maximum=MAX_U32)
                if "start_insn" in thread:
                    v.integer(thread["start_insn"], loc + ".start_insn", minimum=0)

    if v.errors:
        raise ManifestError("invalid manifest:\n" + "\n".join("  - " + e for e in v.errors))


def _no_duplicate_keys(pairs: List[tuple]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate key %r" % key)
        out[key] = value
    return out


def _reject_constant(name: str) -> Any:
    raise ValueError("non-finite JSON constant %s is not allowed" % name)


def load_json_strict(path: Path) -> Any:
    """Read a JSON file, rejecting duplicate keys and NaN/Infinity."""

    text = path.read_text(encoding="utf-8")
    return load_json_text_strict(text)


def load_json_text_strict(text: str) -> Any:
    return json.loads(text, object_pairs_hook=_no_duplicate_keys, parse_constant=_reject_constant)


def load_manifest(package_dir: Path) -> Dict[str, Any]:
    """Load and validate ``<package_dir>/manifest.json``."""

    manifest_path = Path(package_dir) / "manifest.json"
    try:
        data = load_json_strict(manifest_path)
    except FileNotFoundError:
        raise ManifestError("manifest.json not found in %s" % package_dir)
    except UnicodeDecodeError as exc:
        raise ManifestError("manifest.json is not valid UTF-8: %s" % exc)
    except ValueError as exc:
        raise ManifestError("manifest.json is not valid JSON: %s" % exc)
    except OSError as exc:
        raise ManifestError("cannot read manifest.json: %s" % exc)
    validate_manifest(data)
    return data


def resolve_package_file(package_dir: Path, relative: str) -> Path:
    """Resolve a validated relative package path and ensure it stays inside."""

    if (
        not isinstance(relative, str)
        or not relative
        or "\\" in relative
        or ":" in relative
        or PurePosixPath(relative).is_absolute()
        or any(part in ("", ".", "..") for part in relative.split("/"))
    ):
        raise ManifestError("path is not a safe relative package path: %r" % (relative,))
    base = Path(package_dir).resolve()
    candidate = (base / PurePosixPath(relative)).resolve()
    try:
        candidate.relative_to(base)
    except ValueError:
        raise ManifestError("path escapes the package directory: %r" % relative)
    return candidate

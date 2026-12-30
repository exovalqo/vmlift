"""Manifest validation tests (dependency-free JSON Schema equivalent)."""

from __future__ import annotations

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

from tests.common import base_manifest
from vmtrace import (
    ManifestError,
    load_json_strict,
    load_manifest,
    resolve_package_file,
    validate_manifest,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def manifest():
    return base_manifest()


def mutate(path, value=None, delete=False):
    def apply(m):
        target = m
        for key in path[:-1]:
            target = target[key]
        if delete:
            del target[path[-1]]
        else:
            target[path[-1]] = value
        return m

    return apply


class TestManifestValid(unittest.TestCase):
    def test_minimal_manifest_is_valid(self):
        validate_manifest(manifest())

    def test_example_manifest_in_repo_is_valid(self):
        data = json.loads((REPO_ROOT / "examples" / "manifest.example.json").read_text(encoding="utf-8"))
        validate_manifest(data)

    def test_fully_populated_manifest_is_valid(self):
        m = manifest()
        m["notes"] = "hello"
        m["capture"]["os_build"] = "22631.4460"
        m["capture"]["clock"] = {"kind": "qpc", "frequency_hz": 10000000}
        m["capture"]["regions"] = [
            {"name": "handlers", "start": "0x140001000", "end": "0x140002000", "note": "test"}
        ]
        m["capture"]["options"] = {"snapshot_interval": 4096, "nested": {"x": [1, 2, 3]}}
        m["images"][0]["guest_path"] = "C:\\Users\\analyst\\sample.exe"
        m["images"][0]["file"] = "modules/1_sample.exe"
        m["images"][0]["sha256"] = "a" * 64
        m["threads"][0]["exit_code"] = None
        m["threads"][0]["image_id"] = 1
        validate_manifest(m)

    def test_optional_manifest_fields_absent_are_ok(self):
        m = manifest()
        for key in ("clock", "options"):
            m["capture"].pop(key)
        validate_manifest(m)

    def test_clock_kinds(self):
        for kind in ("qpc", "monotonic", "none"):
            with self.subTest(kind=kind):
                m = manifest()
                m["capture"]["clock"] = {"kind": kind}
                validate_manifest(m)

    def test_address_forms(self):
        for addr in ("0x0", "0x140000000", "0xffffffffffffffff", "0x0001"):
            with self.subTest(addr=addr):
                m = manifest()
                m["images"][0]["base"] = addr
                validate_manifest(m)

    def test_image_file_in_subdirectory(self):
        m = manifest()
        m["images"][0]["file"] = "modules/sub dir/1_sample.exe"
        validate_manifest(m)


class TestManifestTopLevel(unittest.TestCase):
    def assertInvalid(self, m, fragment):
        with self.assertRaises(ManifestError) as cm:
            validate_manifest(m)
        self.assertIn(fragment, str(cm.exception))

    def test_not_an_object(self):
        for value in ([], "x", 1, None):
            with self.assertRaises(ManifestError):
                validate_manifest(value)

    def test_missing_required_fields(self):
        for key in ("schema", "trace", "arch", "os", "tier", "capture", "threads", "images"):
            with self.subTest(key=key):
                self.assertInvalid(mutate((key,), delete=True)(manifest()), "missing required field")

    def test_unexpected_top_level_field(self):
        self.assertInvalid(mutate(("extra",), 1)(manifest()), "unexpected field")

    def test_bad_enum_values(self):
        cases = [
            (("schema",), "vmtrace-manifest/2"),
            (("arch",), "x86"),
            (("os",), "linux"),
            (("tier",), "C"),
            (("tier",), "b"),
        ]
        for path, value in cases:
            with self.subTest(path=path, value=value):
                self.assertInvalid(mutate(path, value)(manifest()), path[-1])

    def test_notes_must_be_string(self):
        self.assertInvalid(mutate(("notes",), 123)(manifest()), "notes")


class TestManifestTrace(unittest.TestCase):
    def assertInvalid(self, m, fragment):
        with self.assertRaises(ManifestError) as cm:
            validate_manifest(m)
        self.assertIn(fragment, str(cm.exception))

    def test_missing_fields(self):
        for key in ("file", "sha256", "encoding", "record_count", "insn_count"):
            with self.subTest(key=key):
                self.assertInvalid(mutate(("trace", key), delete=True)(manifest()), "missing required field")

    def test_unexpected_field(self):
        self.assertInvalid(mutate(("trace", "extra"), 1)(manifest()), "unexpected field")

    def test_bad_file_paths(self):
        for value in ("", "C:/x", "C:\\x", "/abs", "a/../b", "..", ".", "a\\b", "a//b/./c"):
            with self.subTest(value=value):
                self.assertInvalid(mutate(("trace", "file"), value)(manifest()), "trace.file")

    def test_bad_sha256(self):
        for value in ("", "A" * 64, "a" * 63, "g" * 64, 123):
            with self.subTest(value=value):
                self.assertInvalid(mutate(("trace", "sha256"), value)(manifest()), "trace.sha256")

    def test_bad_encoding(self):
        self.assertInvalid(mutate(("trace", "encoding"), "vmtrace-bin/2")(manifest()), "trace.encoding")

    def test_bad_counts(self):
        for key in ("record_count", "insn_count"):
            for value in (-1, 1.5, "3", True, None):
                with self.subTest(key=key, value=value):
                    self.assertInvalid(mutate(("trace", key), value)(manifest()), "trace." + key)


class TestManifestCapture(unittest.TestCase):
    def assertInvalid(self, m, fragment):
        with self.assertRaises(ManifestError) as cm:
            validate_manifest(m)
        self.assertIn(fragment, str(cm.exception))

    def test_missing_required_fields(self):
        for key in ("tracer", "tracer_version", "started_at", "regions", "dropped_insns"):
            with self.subTest(key=key):
                self.assertInvalid(mutate(("capture", key), delete=True)(manifest()), "missing required field")

    def test_unexpected_field(self):
        self.assertInvalid(mutate(("capture", "extra"), 1)(manifest()), "unexpected field")

    def test_bad_tracer(self):
        for value in ("frida", "PIN", "", 1, None):
            with self.subTest(value=value):
                self.assertInvalid(mutate(("capture", "tracer"), value)(manifest()), "capture.tracer")

    def test_all_tracers_accepted(self):
        for value in ("dynamorio", "pin", "tinyinst", "frida-stalker", "custom"):
            with self.subTest(value=value):
                validate_manifest(mutate(("capture", "tracer"), value)(manifest()))

    def test_bad_string_fields(self):
        for key in ("tracer_version", "os_build"):
            for value in (1, None):
                with self.subTest(key=key, value=value):
                    self.assertInvalid(mutate(("capture", key), value)(manifest()), "capture." + key)

    def test_started_at_requires_timezone(self):
        for value in ("2026-01-01T00:00:00", "2026-01-01 00:00:00Z", "not-a-date"):
            with self.subTest(value=value):
                self.assertInvalid(mutate(("capture", "started_at"), value)(manifest()), "started_at")

    def test_started_at_rejects_impossible_dates(self):
        for value in ("2026-13-40T99:99:99Z", "2026-02-30T00:00:00+00:00"):
            with self.subTest(value=value):
                self.assertInvalid(mutate(("capture", "started_at"), value)(manifest()), "started_at")

    def test_started_at_accepts_offsets_and_fractions(self):
        for value in ("2026-01-01T00:00:00+02:00", "2026-01-01T00:00:00.123456Z"):
            with self.subTest(value=value):
                validate_manifest(mutate(("capture", "started_at"), value)(manifest()))

    def test_clock_validation(self):
        cases = [
            ({}, "missing required field"),
            ({"kind": "wallclock"}, "capture.clock.kind"),
            ({"kind": "qpc", "frequency_hz": 0}, "frequency_hz"),
            ({"kind": "qpc", "frequency_hz": -1}, "frequency_hz"),
            ({"kind": "qpc", "frequency_hz": True}, "frequency_hz"),
            ({"kind": "qpc", "extra": 1}, "unexpected field"),
        ]
        for clock, fragment in cases:
            with self.subTest(clock=clock):
                self.assertInvalid(mutate(("capture", "clock"), clock)(manifest()), fragment)

    def test_regions_validation(self):
        cases = [
            ("not-a-list", "must be an array"),
            ([{}], "missing required field"),
            ([{"name": "", "start": "0x1000", "end": "0x2000"}], "name"),
            ([{"name": "r", "start": "0x1000"}], "missing required field"),
            ([{"name": "r", "start": "1000", "end": "0x2000"}], "start"),
            ([{"name": "r", "start": "0x1000", "end": "0X2000"}], "end"),
            ([{"name": "r", "start": "0x2000", "end": "0x2000"}], "greater than start"),
            ([{"name": "r", "start": "0x3000", "end": "0x2000"}], "greater than start"),
            ([{"name": "r", "start": "0x1000", "end": "0x2000", "note": 5}], "note"),
            ([{"name": "r", "start": "0x1000", "end": "0x2000", "x": 1}], "unexpected field"),
        ]
        for regions, fragment in cases:
            with self.subTest(regions=regions):
                self.assertInvalid(mutate(("capture", "regions"), regions)(manifest()), fragment)

    def test_options_must_be_object(self):
        self.assertInvalid(mutate(("capture", "options"), [])(manifest()), "capture.options")

    def test_dropped_insns_bounds(self):
        for value in (-1, True, 1.5, "0"):
            with self.subTest(value=value):
                self.assertInvalid(mutate(("capture", "dropped_insns"), value)(manifest()), "dropped_insns")


class TestManifestImagesAndThreads(unittest.TestCase):
    def assertInvalid(self, m, fragment):
        with self.assertRaises(ManifestError) as cm:
            validate_manifest(m)
        self.assertIn(fragment, str(cm.exception))

    def test_images_must_be_array(self):
        self.assertInvalid(mutate(("images",), {})(manifest()), "images")

    def test_images_empty_allowed_when_no_thread_references_one(self):
        m = manifest()
        m["images"] = []
        m["threads"][0].pop("image_id")
        validate_manifest(m)

    def test_thread_referencing_image_when_images_empty_is_invalid(self):
        self.assertInvalid(mutate(("images",), [])(manifest()), "references unknown image id")

    def test_image_fields(self):
        cases = [
            ({}, "missing required field", None),
            ({"id": 0}, "images[0].id", "id"),
            ({"id": True}, "images[0].id", "id"),
            ({"name": ""}, "images[0].name", "name"),
            ({"base": "140000000"}, "images[0].base", "base"),
            ({"size": 0}, "images[0].size", "size"),
            ({"sha256": "A" * 64}, "images[0].sha256", "sha256"),
            ({"file": "../x"}, "images[0].file", "file"),
            ({"extra": 1}, "unexpected field", None),
            ({"guest_path": 5}, "guest_path", "guest_path"),
        ]
        for patch, fragment, key in cases:
            m = manifest()
            if key is None and "missing required field" in fragment:
                for missing in ("id", "name", "base", "size"):
                    m["images"][0].pop(missing)
            else:
                m["images"][0].update(patch)
            with self.subTest(patch=patch):
                self.assertInvalid(m, fragment)

    def test_duplicate_image_id(self):
        m = manifest()
        second = dict(m["images"][0])
        m["images"].append(second)
        self.assertInvalid(m, "duplicate image id")

    def test_threads_must_be_nonempty_array(self):
        self.assertInvalid(mutate(("threads",), {})(manifest()), "threads")
        self.assertInvalid(mutate(("threads",), [])(manifest()), "at least one thread")

    def test_thread_fields(self):
        cases = [
            ({"tid": 0}, "threads[0].tid"),
            ({"tid": 0x100000000}, "threads[0].tid"),
            ({"tid": True}, "threads[0].tid"),
            ({"pid": -1}, "threads[0].pid"),
            ({"pid": 0x100000000}, "threads[0].pid"),
            ({"image_id": 0}, "threads[0].image_id"),
            ({"image_id": 2}, "references unknown image id"),
            ({"exit_code": -0x80000001}, "threads[0].exit_code"),
            ({"exit_code": 0x100000000}, "threads[0].exit_code"),
            ({"exit_code": "0"}, "threads[0].exit_code"),
            ({"start_insn": -1}, "threads[0].start_insn"),
            ({"extra": 1}, "unexpected field"),
        ]
        for patch, fragment in cases:
            with self.subTest(patch=patch):
                self.assertInvalid(self._with_thread_patch(patch), fragment)

    def _with_thread_patch(self, patch):
        m = manifest()
        m["threads"][0].update(patch)
        return m

    def test_duplicate_tid(self):
        m = manifest()
        m["threads"].append(dict(m["threads"][0]))
        self.assertInvalid(m, "duplicate tid")

    def test_missing_thread_required_fields(self):
        for key in ("tid", "pid"):
            m = manifest()
            del m["threads"][0][key]
            with self.subTest(key=key):
                self.assertInvalid(m, "missing required field")

    def test_exit_code_accepts_negative_and_null(self):
        for value in (-1, -0x80000000, 0, None):
            with self.subTest(value=value):
                validate_manifest(mutate(("threads", 0, "exit_code"), value)(manifest()))

    def test_image_id_zero_rejected(self):
        m = manifest()
        m["threads"][0].pop("image_id")
        validate_manifest(m)


class TestManifestLoading(unittest.TestCase):
    def test_load_json_strict_rejects_duplicate_keys(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "x.json"
            p.write_text('{"a": 1, "a": 2}', encoding="utf-8")
            with self.assertRaises(ValueError):
                load_json_strict(p)

    def test_load_json_strict_rejects_nan_and_infinity(self):
        with tempfile.TemporaryDirectory() as td:
            for text in ('{"a": NaN}', '{"a": Infinity}', '{"a": -Infinity}'):
                p = Path(td) / "x.json"
                p.write_text(text, encoding="utf-8")
                with self.subTest(text=text):
                    with self.assertRaises(ValueError):
                        load_json_strict(p)

    def test_load_manifest_success(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "manifest.json").write_text(json.dumps(manifest()), encoding="utf-8")
            data = load_manifest(Path(td))
            self.assertEqual(data["schema"], "vmtrace-manifest/1")

    def test_load_manifest_errors(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            with self.assertRaisesRegex(ManifestError, "not found"):
                load_manifest(root)
            (root / "manifest.json").write_bytes(b"\xff\xfe")
            with self.assertRaisesRegex(ManifestError, "UTF-8"):
                load_manifest(root)
            (root / "manifest.json").write_text("{bad json", encoding="utf-8")
            with self.assertRaisesRegex(ManifestError, "not valid JSON"):
                load_manifest(root)
            (root / "manifest.json").write_text("{}", encoding="utf-8")
            with self.assertRaises(ManifestError):
                load_manifest(root)

    def test_load_manifest_rejects_duplicate_keys(self):
        with tempfile.TemporaryDirectory() as td:
            Path(td, "manifest.json").write_text('{"a": 1, "a": 2}', encoding="utf-8")
            with self.assertRaises(ManifestError):
                load_manifest(Path(td))

    def test_resolve_package_file_stays_inside(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            resolved = resolve_package_file(root, "modules/a.bin")
            self.assertEqual(resolved, (root / "modules" / "a.bin").resolve())
            with self.assertRaises(ManifestError):
                resolve_package_file(root, "../outside.bin")
            with self.assertRaises(ManifestError):
                resolve_package_file(root, "C:/Windows/win.ini")
            with self.assertRaises(ManifestError):
                resolve_package_file(root, "/etc/passwd")


if __name__ == "__main__":
    unittest.main()

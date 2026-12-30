"""Command line interface for the vmtrace VMTrace v1 package tools."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, List, Optional

from . import __version__
from .errors import VmtraceError
from .package import CapturePackage, format_inspect_text
from .replay import ReplayReport, replay_package

EXIT_OK = 0
EXIT_WARNINGS = 1
EXIT_ERROR = 2


def _print_json(value: Any) -> None:
    print(json.dumps(value, indent=2, sort_keys=False))


def _cmd_validate(args: argparse.Namespace) -> int:
    pkg = CapturePackage.load(args.package)
    replay: Optional[ReplayReport] = None
    if not args.no_replay:
        replay = replay_package(pkg)
    warnings: List[str] = list(pkg.stats.warnings)
    if replay is not None:
        warnings.extend(replay.warnings)

    result: Any = {
        "package": str(pkg.path),
        "valid": True,
        "tier": pkg.manifest["tier"],
        "record_count": pkg.stats.record_count,
        "insn_count": pkg.stats.insn_count,
        "gap_count": pkg.stats.gap_count,
        "warnings": warnings,
    }
    if replay is not None:
        result["replay"] = replay.to_dict()

    if args.json:
        _print_json(result)
    else:
        status = "valid" if not warnings else "valid with warnings"
        print("%s: %s (tier %s, %d records, %d insns, %d gaps)" % (
            status, pkg.path, pkg.manifest["tier"], pkg.stats.record_count,
            pkg.stats.insn_count, pkg.stats.gap_count,
        ))
        if replay is not None:
            print(
                "replay: %d insns verified, %d resyncs, %d gaps, %d unsupported"
                % (replay.verified_insns, replay.resyncs, replay.gaps, replay.unsupported)
            )
        for warning in warnings:
            print("warning: %s" % warning)
    return EXIT_WARNINGS if warnings else EXIT_OK


def _cmd_inspect(args: argparse.Namespace) -> int:
    pkg = CapturePackage.load(args.package)
    info = pkg.inspect_dict()
    if args.json:
        _print_json(info)
    else:
        print(format_inspect_text(info))
    return EXIT_WARNINGS if info.get("warnings") else EXIT_OK


def _cmd_replay(args: argparse.Namespace) -> int:
    pkg = CapturePackage.load(args.package)
    report = replay_package(pkg)
    exit_code = EXIT_WARNINGS if report.warnings else EXIT_OK
    if args.json:
        _print_json({"package": str(pkg.path), "ok": not report.warnings, "replay": report.to_dict()})
    else:
        print(
            "replay: %d insns verified, %d resyncs, %d gaps, %d unsupported"
            % (report.verified_insns, report.resyncs, report.gaps, report.unsupported)
        )
        for thread in report.threads:
            print(
                "  tid %d: %d verified, %d resyncs, %d gaps, %d unsupported%s"
                % (
                    thread.tid, thread.verified_insns, thread.resyncs, thread.gaps,
                    len(thread.unsupported),
                    "" if not thread.stopped_early else " (stopped: %s)" % thread.stopped_early,
                )
            )
        for warning in report.warnings:
            print("warning: %s" % warning)
    return exit_code


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vmtrace",
        description="Validate, inspect and replay VMTrace v1 capture packages.",
    )
    parser.add_argument("--version", action="version", version="vmtrace " + __version__)
    sub = parser.add_subparsers(dest="command", metavar="command")

    p_validate = sub.add_parser(
        "validate",
        help="check manifest, binary stream, semantic rules and concrete replay",
    )
    p_validate.add_argument("package", help="capture package directory (*.vmt)")
    p_validate.add_argument("--no-replay", action="store_true", help="skip concrete replay checks")
    p_validate.add_argument("--json", action="store_true", help="machine-readable output")
    p_validate.set_defaults(func=_cmd_validate)

    p_inspect = sub.add_parser("inspect", help="print package statistics and metadata")
    p_inspect.add_argument("package", help="capture package directory (*.vmt)")
    p_inspect.add_argument("--json", action="store_true", help="machine-readable output")
    p_inspect.set_defaults(func=_cmd_inspect)

    p_replay = sub.add_parser("replay", help="verify the concrete executed path against the trace")
    p_replay.add_argument("package", help="capture package directory (*.vmt)")
    p_replay.add_argument("--json", action="store_true", help="machine-readable output")
    p_replay.set_defaults(func=_cmd_replay)

    parser.set_defaults(func=None)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.func is None:
        parser.print_help()
        return EXIT_OK
    try:
        return int(args.func(args))
    except VmtraceError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return EXIT_ERROR
    except OSError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())

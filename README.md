# vmlift

Trace-driven lifting for virtualized / protected code (unknown and custom VMs).

> **Status: design stage.** No implementation yet. This repository currently
> contains the design document and the VMTrace v1 capture format.

## Scope

`vmlift` is meant for analysing unknown VM-based obfuscation, for example in
malware or in software you are authorised to test:

* **Capture** happens inside a disposable Windows VM with a separate user-mode
  DBI tracer (DynamoRIO first; Pin / TinyInst / Frida Stalker as alternates).
  Captures are instruction-level traces written in the VMTrace v1 format.
* **Lifting** happens offline on the host. The lifter segments the trace into
  VM handlers, symbolically summarizes each handler, clusters equivalent
  handlers, recovers the VM model (VIP, VSP, virtual context) and emits a
  simplified SSA IR and pseudocode for the executed path.
* **Kernel-mode VMs** are out of scope for the first capture backend. A future
  fallback can reuse `qemu-wintrace`'s TCG plugin with an instruction-trace
  mode.

`vmlift` is a standalone project. It is not part of `qemu-wintrace` and does
not run untrusted code on the analysis host.

## Current code

The first implementation milestone is now available in `src/vmtrace`:

* dependency-free VMTrace v1 binary codec
* strict manifest validation and package path checks
* package semantic validation, counters and inspection summaries
* compact Tier B replay verifier for a useful x86-64 integer subset
* `vmtrace validate`, `vmtrace inspect` and `vmtrace replay` commands
* synthetic capture generator in `examples/make_demo_capture.py`

Run the demo without a guest or DBI backend:

```powershell
python examples/make_demo_capture.py -o build/demo.vmt
$env:PYTHONPATH = (Resolve-Path src).Path
python -m vmtrace validate build/demo.vmt
```

## Documents

| File | Contents |
| --- | --- |
| [docs/design.md](docs/design.md) | Architecture, capture requirements, lifting pipeline, limits, milestones |
| [docs/vmtrace-v1.md](docs/vmtrace-v1.md) | VMTrace v1 package and binary trace format specification |
| [schema/vmtrace-manifest-v1.schema.json](schema/vmtrace-manifest-v1.schema.json) | JSON Schema for `manifest.json` |
| [examples/manifest.example.json](examples/manifest.example.json) | Illustrative manifest |

## Safety

Traces may contain raw memory values, strings, pointers and secrets from the
guest. Keep them local, git-ignored and out of public issue reports. Run
samples only in an isolated, snapshot-backed VM. This project is for analysis
and research, not for circumventing licensing or DRM.

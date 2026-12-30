# VMTrace v1

VMTrace is the interchange format between a guest DBI tracer and the offline
`vmlift` tools. A capture is a **package directory** (conventionally named
`<name>.vmt/`, optionally zipped for transfer) containing:

```
capture.vmt/
  manifest.json        required, JSON, conforms to the manifest schema
  trace.bin            required, binary record stream (this specification)
  modules/             optional, image files referenced by manifest.json
  NOTES.md             optional, free-form notes
```

All multi-byte integers are **little-endian**. There is no alignment padding.
Addresses are unsigned 64-bit values in the binary stream and lowercase
`0x...` hex strings in `manifest.json`. Strings are UTF-8 without a terminator.

This document specifies format version **1.0**. The companion JSON Schema
covers `manifest.json`; `trace.bin` is specified here.

## 1. Design goals

1. **Self-contained.** The trace carries instruction bytes, memory operand
   values and enough register snapshots to replay and symbolically lift the
   executed path without the live VM.
2. **Compact by default.** Tier B stores full register snapshots only where
   needed and reconstructs the rest by deterministic replay of instruction
   semantics. Tier A trades size for an exact register snapshot on every
   instruction.
3. **Explicit gaps.** Code the tracer could not observe (syscalls, kernel
   transitions, uninstrumented modules, exceptions, buffer loss) is marked
   with a `GAP` record and a resynchronisation snapshot instead of silently
   disappearing.
4. **Extensible.** Unknown records are skipped using the record length;
   reserved ranges leave room for future record types.

Tier **A** (exact) and Tier **B** (compact) are both accepted by the same
reader. The manifest's `tier` field declares which one a capture uses.

## 2. Package and manifest

`manifest.json` must validate against
[`schema/vmtrace-manifest-v1.schema.json`](../schema/vmtrace-manifest-v1.schema.json).
Required top-level fields: `schema` (`"vmtrace-manifest/1"`), `trace`,
`arch` (`"x86_64"`), `os` (`"windows"`), `tier` (`"A"` or `"B"`), `capture`,
`threads` and `images`.

Key points:

* `trace.file` is relative to the package directory. `trace.sha256` is the
  lowercase SHA-256 of `trace.bin`. `trace.record_count` and
  `trace.insn_count` must equal the matching values in the `END` record.
* `threads[]` maps each `tid` to its `pid`, optional entry `image_id` (from
  `images[].id`) and optional `exit_code`.
* `images[]` lists loaded modules: `id`, `name`, `base`, `size`, optional
  `guest_path` (for reference), optional `file` relative to the package and
  optional `sha256` of that file. Image files let the lifter verify
  instruction bytes and provide code bytes for addresses outside the trace.
* `capture.regions[]` documents address ranges of interest (for example a
  suspected VM handler pool). They are hints, not filters.
* `capture.clock` describes the units of `TIMESTAMP` records: `qpc`,
  `monotonic` or `none`. The epoch is tracer-defined and only meaningful
  within one capture.
* `capture.dropped_insns` reports instructions the tracer knows it lost. A
  capture with `dropped_insns > 0` is still readable but must be treated as
  incomplete.

## 3. Register model

Version 1 defines a fixed set of **20** 64-bit registers (`REGS20`, 160 bytes
in this exact order):

| Index | Register | Notes |
| ---: | --- | --- |
| 0 | `rax` | |
| 1 | `rbx` | |
| 2 | `rcx` | |
| 3 | `rdx` | |
| 4 | `rsi` | |
| 5 | `rdi` | |
| 6 | `rbp` | |
| 7 | `rsp` | |
| 8 | `r8` | |
| 9 | `r9` | |
| 10 | `r10` | |
| 11 | `r11` | |
| 12 | `r12` | |
| 13 | `r13` | |
| 14 | `r14` | |
| 15 | `r15` | |
| 16 | `rip` | Must equal the associated instruction `pc` |
| 17 | `rflags` | Value before the instruction executes |
| 18 | `fs_base` | Windows TEB base |
| 19 | `gs_base` | Usually 0 in user mode |

A **snapshot** is `REGS20` captured **before** the instruction at the
associated `pc` executes. Instructions that read or write architectural state
outside `REGS20` (XMM/YMM/ZMM, x87, FPU control/status, MSRs, debug registers,
segment selectors, PKRU, etc.) are marked `OPAQUE` and must be followed by a
new snapshot, see [§5](#5-insn-0x03).

## 4. Record framing

Every record in `trace.bin` has a 4-byte header:

```
+0  u8   type
+1  u8   flags        reserved, must be 0 in v1 (readers must ignore)
+2  u16  payload_len  length of payload in bytes (0..65535)
+4  u8   payload[payload_len]
```

Readers must skip unknown record types using `payload_len`. Unknown flags
must be preserved as opaque bits by tools that rewrite traces.

### Record types

| Type | Name | Payload fixed fields |
| ---: | --- | --- |
| `0x00` | `END` | `u64 record_count`, `u64 insn_count`, `u64 gap_count`, `u64 dropped_insns` |
| `0x01` | `TRACE_HEADER` | see below |
| `0x02` | `THREAD_START` | `u32 tid`, `u32 pid`, `u32 image_id`, `u32 flags`, `REGS20` |
| `0x03` | `INSN` | see below |
| `0x04` | `GAP` | see below |
| `0x05` | `THREAD_EXIT` | `u32 tid`, `u32 exit_code`, `u64 insn_count` |
| `0x06` | `TIMESTAMP` | `u32 tid`, `u32 reserved`, `u64 ticks` |
| `0x07` | `MARKER` | see below |

`0x08`–`0x7F` are reserved for future public records. `0x80`–`0xFF` are
private/vendor records. Generic readers skip both ranges.

### Stream ordering rules

1. `TRACE_HEADER` must be the first record. `END` must be the last record;
   nothing may follow `END` in the file.
2. `record_count` in `END` equals the number of records in the file
   **excluding** the `END` record itself (so it includes `TRACE_HEADER`).
   `insn_count` equals the number of `INSN` records, `gap_count` the number
   of `GAP` records.
3. Each `tid` has exactly one `THREAD_START` before its first `INSN`, `GAP`
   or `THREAD_EXIT`; a tid must not be started twice.
4. Records of different threads may be interleaved in any order. Records of a
   single thread appear in execution order. Tools reconstruct per-thread
   streams; no global instruction ordering is implied unless `TIMESTAMP`
   records are present.
5. Every `INSN`, `GAP`, `THREAD_EXIT` and non-global `TIMESTAMP`/`MARKER`
   refers to a tid that has already had its `THREAD_START`, and must not
   appear after that tid's `THREAD_EXIT`.

## 5. INSN (0x03)

Emitted once per executed instruction, in execution order per thread.

Payload layout, in order:

```
u32  tid
u64  pc
u8   len                   1..15
u8   bytes[len]            raw instruction bytes as executed
u8   insn_flags
REGS20                      present only if insn_flags & 0x01 (SNAPSHOT)
u16  n_reads
repeat n_reads times:
    u64 addr
    u8  size               1..255
    u8  data[size]         raw bytes in memory order
u16  n_writes
repeat n_writes times:
    u64 addr
    u8  size               1..255
    u8  data[size]         raw bytes in memory order
```

`insn_flags`:

| Bit | Name | Meaning |
| ---: | --- | --- |
| `0x01` | `SNAPSHOT` | A `REGS20` snapshot (state before this instruction) follows `insn_flags`. |
| `0x02` | `OPAQUE` | The instruction reads or writes state outside `REGS20`, or is otherwise not faithfully modelled by the lifter. |
| `0x04`–`0x80` | reserved | Must be 0 in v1. |

### Memory operand rules

* `n_reads` lists **every** data read performed by the instruction,
  including implicit stack reads (`push`, `pop`, `call`, `ret`, `enter`,
  `leave`) and the read half of read-modify-write instructions. Instruction
  fetch is not a data read and is never listed.
* `n_writes` lists **every** data write with the final bytes written.
* `data` is the raw memory bytes in memory order. For a numeric little-endian
  value, `data[0]` is the least significant byte.
* Each entry covers 1–255 bytes. Larger accesses (for example `rep movsb`
  blocks) are split into multiple entries. `size == 0` is invalid.
* If an instruction performs no data access, both counts are 0.
* Reads are listed before writes. Within each list, entries are in access
  order where the architecture makes it deterministic; consumers use the
  (address, size, data) triple, not the order, to identify operands.
* Addresses are **concrete effective addresses** as resolved by the tracer
  (segment bases included). The lifter recomputes addresses from the
  instruction and the register state and rejects a trace when they disagree.
* `rep`-prefixed instructions may be reported either as one `INSN` with all
  memory entries or as multiple `INSN` records if the tracer splits them
  (typical for DBI). Both are valid as long as each record's `bytes`, `pc`
  and memory entries are accurate.

### OPAQUE and snapshots

* A `SNAPSHOT` on an `INSN` is the register state **before** that
  instruction. `regs[16]` (`rip`) must equal `pc`.
* `OPAQUE` is required for any instruction whose result depends on state
  outside `REGS20` (for example `xmm`/`ymm`/`zmm`, `x87`, `rdtsc`, `cpuid`,
  `rdmsr`, `xgetbv`, `xsave`, most string instructions if their operands are
  not captured). The tracer must emit a `SNAPSHOT` on the **next** `INSN` of
  the same thread (the state after the opaque instruction), or a `GAP`
  carrying that post-state if recording resumes after a discontinuity. If the
  opaque instruction is the thread's last traced instruction, no post-state
  snapshot is needed.
* Instructions that only use `REGS20` and captured memory may still be marked
  `OPAQUE` defensively; this is valid and forces the lifter to resynchronise.

### Tier requirements

* **Tier A:** every `INSN` carries `SNAPSHOT`.
* **Tier B:** state is supplied as follows:
  1. `THREAD_START` supplies the state for the first `INSN` of a thread
     (`THREAD_START.regs.rip` must equal that instruction's `pc`); a
     `SNAPSHOT` on that first `INSN` is optional.
  2. `GAP` supplies the state for the next `INSN` of that thread
     (`GAP.regs.rip == GAP.pc ==` that instruction's `pc`); a `SNAPSHOT` on
     that `INSN` is optional.
  3. The first `INSN` after an `OPAQUE` instruction (unless the opaque
     instruction was the thread's last traced instruction) MUST carry a
     `SNAPSHOT`.
  4. Additional `SNAPSHOT`s are optional anchors wherever the tracer chooses
     (for example every N instructions, at basic-block entries, indirect
     branches or handler boundaries).

  Between snapshots, the lifter replays instruction semantics from the last
  state it has (snapshot, `THREAD_START` or `GAP`) using the recorded memory
  read values and verifies any recorded snapshots and writes it encounters.

## 6. GAP (0x04)

Marks a discontinuity in a thread's instruction stream: code that executed
between the previous event and the resumption point but was not recorded.
Typical causes are a syscall transition, kernel callback, exception,
uninstrumented module, or lost buffer. The lifter treats a gap as an
uninterpreted step and resynchronises from the supplied snapshot.

Payload:

```
u32  tid
u8   reason
u8   reserved[3]          must be 0
u64  pc                   address of the next traced instruction (nonzero)
REGS20                    state before the instruction at pc
```

`reason` values:

| Value | Meaning |
| ---: | --- |
| `0` | other / unknown |
| `1` | uninstrumented code (outside instrumentation scope) |
| `2` | syscall or kernel transition |
| `3` | exception or signal handling |
| `4` | decoder failure in the tracer |
| `5` | capture buffer loss (trace incomplete across this point) |

`regs[16]` (`rip`) must equal `pc`. The next `INSN` for this thread must have
`pc` equal to this `pc`; it need not carry its own snapshot (the GAP snapshot
already supplies the state).

A GAP does not end a thread, and `GAP.pc` is always a real traced instruction
address where recording resumes. If a thread stops for good (for example it
is terminated inside the kernel), emit `THREAD_EXIT` instead; no GAP is
needed for the untraced tail.

## 7. TRACE_HEADER (0x01)

Payload, 28 bytes:

```
char magic[8]        "VMTRACE1" (56 4d 54 52 41 43 45 31)
u16  version_major   1
u16  version_minor   0
u8   arch            1 = x86_64
u8   pointer_size    8
u8   register_width  8
u8   register_count  20
u64  host_start_qpc  tracer epoch in clock ticks, 0 if unavailable
u32  flags           reserved, must be 0
```

Readers must reject unknown major versions and accept minor versions greater
than 0 by ignoring unknown trailing payload bytes only if the framing allows;
for v1 known records, payload lengths must match exactly.

## 8. THREAD_START (0x02)

Payload, 176 bytes:

```
u32    tid
u32    pid
u32    image_id      0 = unknown, otherwise manifest images[].id
u32    flags         reserved, must be 0
REGS20 regs          state before the thread's first traced instruction
```

`tid` must be nonzero (0 is reserved for global records). `regs.rip` must
equal the `pc` of the thread's first `INSN`.

## 9. THREAD_EXIT (0x05)

Payload, 16 bytes: `u32 tid`, `u32 exit_code` (0 if unknown),
`u64 insn_count` for that thread. The exit code is an OS process/thread exit
code as observed by the tracer, or 0 if unavailable.

## 10. TIMESTAMP (0x06)

Payload, 16 bytes: `u32 tid` (0 = global), `u32 reserved` (0), `u64 ticks`.
Applies to the next event of the referenced thread (or the next record for
global). Units and epoch come from `manifest.capture.clock`. Timestamps are
informational; instruction streams are ordered per thread without them.

## 11. MARKER (0x07)

Free-form anchor for tools. Payload:

```
u32  tid            0 = global
u16  name_len
u32  blob_len
u8   name[name_len] UTF-8
u8   blob[blob_len] arbitrary bytes
```

Markers do not affect replay. Examples: `vm_entry`, `vm_exit`, `stage2`,
`input_len`. Total payload must fit in 65535 bytes; split large blobs.

## 12. END (0x00)

Payload, 32 bytes:

```
u64 record_count     records before END (includes TRACE_HEADER)
u64 insn_count       number of INSN records
u64 gap_count        number of GAP records
u64 dropped_insns    instructions the tracer knows were lost
```

`dropped_insns > 0` marks an incomplete capture; readers should still parse
the stream and surface the count as a warning.

## 13. Size guidance

With Tier B, snapshots every 4096 instructions and typical memory operands,
one `INSN` costs roughly 25–45 bytes before compression. A 10-million
instruction capture is therefore on the order of 250–450 MB raw. Tier A adds
160 bytes per instruction and is only intended for short, exact windows
(hundreds of thousands of instructions). Tracers should provide
start/stop regions and an instruction cap; packages may be archived with a
standard compressor.

## 14. Validation checklist

A conforming reader/validator checks at least:

1. `manifest.json` validates against the schema; `trace.file` exists, is
   inside the package, and matches `trace.sha256`.
2. `TRACE_HEADER` magic, version 1.x, `arch=1`, `pointer_size=8`,
   `register_width=8`, `register_count=20`.
3. `END` is the last record; the file ends exactly after it; the three counts
   match the records actually present.
4. Every record payload is fully consumed and has no trailing bytes.
5. `THREAD_START` tids are unique and nonzero; no `INSN`/`GAP`/`THREAD_EXIT`
   for unknown or already-exited tids; `THREAD_START.regs.rip` equals the
   first `INSN.pc`.
6. Every `INSN.len` is 1..15; `bytes` and `data` sizes match `len`/`size`;
   `size` is 1..255; `INSN.pc` is nonzero for x86-64 canonical user code
   (zero is rejected).
7. Every snapshot's `rip` equals its `pc`.
8. Tier A: every `INSN` has `SNAPSHOT`. Tier B: every `INSN` following an
   `OPAQUE` instruction (other than the thread's last traced instruction)
   has `SNAPSHOT`; first-insn-of-thread and post-GAP state come from
   `THREAD_START` and `GAP` respectively.
9. Replay consistency (Tier B): executing each non-OPAQUE instruction from
   the last snapshot yields the recorded memory read addresses/values, the
   recorded write addresses/values, and any later snapshot. Mismatches are
   trace errors (`ConsistencyError`), not silently ignored.
10. `GAP.pc` is nonzero and equals `GAP.regs.rip`; the next `INSN` of that
    thread has the same `pc`.
11. No records follow `THREAD_EXIT` for that tid (except a repeated exit,
    which is invalid).
12. Unknown record types in `0x08`–`0xFF` are skipped without error.

## 15. Change policy

Version 1.x readers must accept all 1.x minor versions: minor versions may
add new record types or optional trailing data in new types, but must not
change the layout or meaning of existing record types. Breaking changes
require a new major version and a new package convention
(`vmtrace-manifest/2`, `vmtrace-bin/2`).

## 16. Not yet covered (v1 limitations)

* **x86-64 only.** 32-bit/WoW64 capture needs a future register model and
  mode field.
* **User-mode capture only.** Kernel-mode execution appears as `GAP` records
  (reason 2). Kernel VM lifting needs a kernel-mode or full-system tracer
  later.
* **No SIMD/FPU state model.** Such instructions are `OPAQUE` and need
  snapshots; they cannot be lifted symbolically in v1.
* **No syscall argument records.** Syscalls are gaps for now; a sidecar or
  v1 minor extension can add structured syscall events.
* **No global memory image.** Only values actually read and written are
  present. Lifting never needs addresses the path did not touch; static
  recovery of cold handlers is future work.

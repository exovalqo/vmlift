# vmlift design

Status: **design draft**, no implementation yet.
Target: unknown / custom VM-based obfuscation in x86-64 Windows user-mode code,
captured by a separate guest DBI tracer and lifted offline on the host.

Related: [VMTrace v1 specification](vmtrace-v1.md) and the manifest
[JSON Schema](../schema/vmtrace-manifest-v1.schema.json).

## 1. Problem

A VM-based protector compiles protected logic into bytecode and ships a set of
native **handlers** plus a **dispatcher**. At run time the dispatcher fetches
bytecode bytes from a virtual instruction pointer (**VIP**), indexes a handler
table, and jumps to a handler. Handlers pop operands from a virtual stack
(**VSP**), operate on a virtual register context, and return to the
dispatcher. Each handler does something simple; the difficulty is that:

* handler addresses and code are mutated or generated per binary,
* control flow is dominated by indirect jumps through the dispatcher,
* the native code is a long sequence of small, repeated VM effects,
* real logic only shows up after stitching many handlers together.

For an unknown VM (for example in malware), there are no handler signatures
or known opcode maps. A **trace-driven** approach avoids needing them up
front: record one concrete execution path, recognize the repeated
dispatch/handler structure in the trace, lift each handler into a symbolic
summary, and rebuild the executed virtual program from those summaries.

This recovers the semantics of the **executed path**. Recovering other paths
needs repeated captures or later path exploration (§7.6).

## 2. Goals and non-goals

Goals for the first usable version:

1. Capture an x86-64 Windows user-mode instruction trace in a disposable VM
   via a DBI tracer and convert it into VMTrace v1.
2. Validate and replay the trace on the host, including consistency checks
   against recorded register snapshots and memory values.
3. Segment the trace into native code, VM sessions and handler invocations
   using heuristics plus an optional manual overlay.
4. Symbolically summarize handlers (effects and path conditions), simplify
   and cluster them.
5. Recover enough of the VM model (VIP, VSP, virtual context, handler
   semantics) to emit a readable IR and pseudocode for VM segments.

Non-goals for v1:

* Full static devirtualization of code that never executed.
* Lifting kernel-mode VMs. User-mode DBI cannot see ring 0; those appear as
  gaps and are out of scope until a kernel/full-system capture backend exists.
* 32-bit / WoW64 capture.
* SIMD/FPU semantics. Such instructions are handled as opaque boundaries.
* Defeating anti-instrumentation or DRM/licensing checks.
* Providing a decompiler for native code outside VM segments.

## 3. Operating assumptions and safety

* Captures are produced in a disposable Windows VM with snapshots and no
  untrusted network access. The analyser never runs the sample on the host.
* The DBI tracer runs in the guest process. It may be detected or fail on
  hostile samples; the architecture therefore treats capture as best-effort
  and allows gaps, retries with a different backend, or a future full-system
  capture fallback.
* Traces are untrusted input to host tools: every offset, length and count is
  bounds-checked; memory consumption is bounded (see §9).
* Traces contain raw memory values and possibly secrets. They stay local and
  out of version control and public tickets.

## 4. Architecture

```
 Disposable Windows VM                      Analysis host (offline)
 ┌──────────────────────────────┐          ┌──────────────────────────────────┐
 │ target process               │          │ vmlift                           │
 │   ├─ native code             │  .vmt    │  L0 load + validate + replay     │
 │   └─ VM handlers / bytecode  │─────────►│  L1 segment: native/VM/handlers  │
 │          ▲                   │ capture  │  L2 symbolic handler summaries   │
 │   DBI tracer (user mode)     │          │  L3 VM model + opcode templates  │
 │   records insns, mem, regs   │          │  L4 IR + pseudocode + reports    │
 └──────────────────────────────┘          └──────────────────────────────────┘
```

The host side is split into two Python packages so the file format stays
small and dependency-free:

* **`vmtrace`** — manifest validation, binary codec, replay verifier,
  inspection. Standard library only.
* **`vmlift`** — segmentation, symbolic execution, simplification, model
  recovery, IR emission. Optional dependencies: `triton-library` (symbolic
  x86-64 semantics; primary) and optionally `capstone` for native
  disassembly in reports.

A future capture backend can be a `qemu-wintrace` plugin `insns=on` mode for
kernel-mode or anti-DBI cases; nothing in the lifter depends on how VMTrace
was produced.

## 5. Capture layer

### 5.1 Requirements

The trace must let an offline tool replay the concrete path and know every
memory value each instruction consumed:

* every executed user-mode instruction of the target thread(s), in order,
  with its original bytes,
* concrete effective addresses and values for all data reads and writes,
* a full `REGS20` snapshot at thread start, after gaps, after opaque
  instructions, and optionally as anchors,
* gaps marked with a reason and a resynchronisation snapshot.

VMTrace v1 encodes exactly this. See [vmtrace-v1.md](vmtrace-v1.md).

### 5.2 Backends

| Backend | Role | Notes |
| --- | --- | --- |
| DynamoRIO client | **Primary** | Open source, mature Windows x64 DBI. A small client attaches to the target, records basic-block instruction stream with instruction bytes, register snapshots and memory operand values, and writes `trace.bin` + `manifest.json`. |
| Intel Pin tool | Secondary | Well-documented instruction callbacks; licensing is research-oriented, so not the default. |
| TinyInst | Lightweight alternate | Small open-source DBI, good as a minimal fallback; less built-in tracing infrastructure, so more instrumentation code is needed. |
| Frida Stalker | Rapid prototype only | Easy to script, too slow for large instruction-level captures. |

A backend is responsible for:

1. **Instrumentation scope.** Trace the main image plus, where practical, all
   user-mode modules, or a configured module/range filter for short captures.
   Instructions outside the scope produce a `GAP(reason=1)` when execution
   returns into scope.
2. **Memory values.** Record complete data reads/writes with absolute
   effective addresses. Safe memory reads are done in the tracer; failed
   reads are treated as capture faults, not zero.
3. **Snapshots.** Emit snapshots per tier rules; a practical default is every
   basic-block entry plus every 2048–4096 instructions (Tier B).
4. **Opaque classification.** Mark instructions touching XMM/YMM/ZMM, x87,
   MSRs, `rdtsc`/`cpuid`, segment/syscall instructions, or anything the
   tracer cannot describe, and snapshot after them.
5. **Gaps.** Intercept syscalls (record a `GAP` at the return site with
   post-state), exceptions, and uninstrumented transitions. Never silently
   drop instructions; if the buffer overflows, end with an explicit gap or
   `dropped_insns > 0`.
6. **Bounds.** Support a maximum instruction count, stop regions and address
   filters so a capture can be limited to the window around a VM segment.
7. **Threads.** Start with single-thread focused captures. Multi-thread
   captures are allowed by the format (per-thread streams), but cross-thread
   instruction ordering is not globally captured.

### 5.3 Known capture limitations

* DBI operates in user mode; driver VMs and kernel callbacks are gaps.
* Hostile samples may detect instrumentation (timing, code integrity, memory
  scans) and take a different path or refuse to run. The design assumes this
  can happen; alternatives are retry with another tracer or a full-system
  capture backend later.
* Self-modifying and generated code is fine because the trace carries the
  executed bytes; offline static module images may disagree with the trace,
  so the lifter uses trace bytes for executed instructions.

## 6. VMTrace v1 in brief

A package is a directory with `manifest.json`, `trace.bin`, optional module
images and a schema-validated metadata block. Instructions are `INSN` records
carrying `tid`, `pc`, bytes, optional flags, optional `REGS20` snapshot, and
lists of memory reads/writes with values. Streams are per-thread; `GAP`,
`THREAD_START`, `THREAD_EXIT`, `TIMESTAMP`, `MARKER` and `END` complete the
format. Full details and the validation checklist are in
[vmtrace-v1.md](vmtrace-v1.md).

## 7. Lifter pipeline

### 7.1 L0 — Package load, validation, concrete replay

`vmtrace` loads the manifest, checks the schema, verifies `trace.bin` hash,
parses records with bounds checks, and enforces the validation checklist.
For each thread it builds a normalized stream of events and runs **concrete
replay** in Tier B:

* state starts from the most recent snapshot (or `THREAD_START`/`GAP`),
* each supported instruction is executed semantically with recorded memory
  read values; computed read/write addresses, read values, write values and
  any later snapshot must match the trace,
* mismatches raise `ConsistencyError` with thread, record index, PC and the
  differing register or memory operand.

Replay is a correctness gate: if the lifter cannot replay the concrete path,
symbolic lifting would be built on sand. OPAQUE instructions reset the state
from the next snapshot.

### 7.2 L1 — Segmentation: native code, VM sessions, handlers

Segmentation works on executed PCs and control flow from the trace; it does
not need a module image, though module ranges and `capture.regions` help.

**VM session signals** (scored over sliding windows, combined by a small
state machine):

* **Dispatcher signature:** a small loop closed by an indirect branch
  (`jmp reg/mem`, `ret`, `call reg`) whose target varies widely while the
  dispatcher PC stays fixed; the target is typically loaded from a table
  indexed by a value fetched from another region (bytecode fetch).
* **Handler signature:** short blocks between dispatcher visits, each ending
  in an indirect jump back to the dispatcher; targets repeat across
  instances; handlers frequently touch a shared context region (same base
  register ± offsets) and a virtual stack.
* **Context save/restore at transitions:** bursts of register spills/fills
  and a stack pivot when entering or leaving VM code.
* **Region mismatch:** execution in dynamically allocated memory, or in a
  region with no module backing, that is not simple generated thunk code.
* **Indirect-branch density:** a window where indirect branches account for a
  large fraction of control transfers and most targets recur.

Output per thread: a list of `Segment`s — `native`, `vm_session`, `unknown` —
and within a VM session, candidate handler invocations `[start_idx, end_idx)`
split at dispatcher PC(s) or indirect-branch targets. Each VM session gets a
confidence score and evidence summary.

Ambiguity is expected on unknown VMs, so an **overlay** file (JSON/YAML) can
pin: VM session start/stop instruction indices, dispatcher PCs, handler entry
PCs, or a region range. Overlays are applied after heuristics and never
required for a clean capture.

### 7.3 L2 — Symbolic handler summaries

For each handler invocation (or a representative subset, cached by handler
entry PC and operand shape), run symbolic execution over its instruction
slice with the concrete trace as the path guide:

* **Initial state.** Concrete `REGS20` from replay at handler entry, so all
  effective addresses stay concrete.
* **Symbolic memory.** Big picture: VM data lives in memory (virtual register
  context, virtual stack), while addresses come from concrete pointer
  registers. On a read from writable memory (stack, heap, VM context, dynamic
  region), the loaded bytes are a fresh symbolic variable `M_a[addr]` unless
  that address was already written in this handler slice, in which case the
  stored expression is used. Reads from image/read-only regions are concrete
  bytes. Memory is modeled byte-wise in little-endian order, with address →
  byte-expression versioning; write addresses must be concrete.
* **Path following.** Instructions execute in the recorded order; conditional
  branch predicates are collected as symbolic **path conditions** while the
  taken direction is taken from the trace. Indirect branch targets that stay
  inside the handler come from the trace; the terminal branch back to the
  dispatcher is not followed and recorded as the handler's terminator.
* **Unsupported cases.** If a computed memory address depends on a symbolic
  value, an instruction is OPAQUE/unsupported, or replay drifts from the
  trace, the handler summary is marked `truncated` at that point with an
  `opaque` effect. It is still useful for model recovery, but it cannot
  yield a full expression for that invocation.
* **Engine.** Primary candidate is Triton (x86-64 instruction semantics and
  ASTs, Python bindings). A small internal interface (`SymEngine`) keeps the
  lifter engine-agnostic so a Miasm or custom subset executor can be dropped
  in; replay at L0 needs only the same instruction model, and Triton can
  serve both. Availability of Windows Python wheels is validated in M1
  before committing to it.

**Summary output** for a handler invocation:

```json
{
  "handler_pc": "0x140012340",
  "inputs": ["M[0x0014f820]:8", "M[0x0014f828]:8"],
  "effects": [
    {"kind": "mem", "addr": "0x0014f820", "size": 8,
     "value": ["xor", ["var", "M[0x0014f820]:8"], ["var", "M[0x0014f828]:8"]]},
    {"kind": "mem", "addr": "0x0014f818", "size": 8,
     "value": ["add", ["var", "M[0x0014f820]:8"], ["const", 4]]}
  ],
  "path_conditions": [],
  "terminator": {"kind": "dispatcher", "next_handler": "0x1400129a0"},
  "truncated": false
}
```

**Simplification.** Before clustering, expressions are normalized: constant
folding, algebraic identities, canonical operand order for commutative
operators, constant reassociation, double negation/not elimination, and
shift/mask cleanup. A stronger MBA pass (linear bit-vector identities or an
e-graph/Z3-backed proof of equality for small expressions) is planned once
the basic pipeline works; raw and simplified forms are both kept for
debugging.

**Clustering.** Canonicalized DAGs are hashed. Handlers with equal effect
graphs across instances form one handler cluster; varying constants become
parameters when they only appear as literal operands, otherwise the cluster
splits. Clusters are ordered by frequency and annotated with their instance
list.

### 7.4 L3 — VM model recovery

From handler summaries and concrete per-instance state:

1. **VIP.** Identify the memory cell or register that (a) points into a
   bytecode-like region, (b) advances between dispatcher visits, and (c) is
   consumed to select the next handler (directly or through a decode step).
2. **VSP.** Identify the pointer that moves between virtual stack slots across
   handlers; stack effects in summaries validate it.
3. **Virtual context (VCTX).** The set of memory slots read/written by
   handlers relative to a base pointer. Slots read before write are virtual
   inputs; slots written are virtual outputs; that set becomes the virtual
   register file for the IR.
4. **Opcode templates.** For each handler cluster, relate the effect
   expression to the VIP bytes consumed, the VSP delta and the VCTX slots
   touched. When a recognizable pattern emerges (push/pop, add/sub/xor with
   a bytecode immediate, load/store, branch, native call, VM exit), the
   handler is mapped to an IR template. Unrecognized clusters remain
   `opaque_handler` nodes with their summarized expression attached.
5. **Bytecode stream.** Emit the executed VM instruction sequence:
   `(vip, handler_cluster, operands, effect template)`, so later stages work
   with VM-level operations rather than native handlers.

When recovery of a role is ambiguous, the model is emitted with labeled
candidates and evidence instead of a single guess, and the overlay file can
pin roles.

### 7.5 L4 — IR and outputs

The trace-following IR is a small SSA-ish representation over 64-bit values.
It is intentionally simple; readability matters more than being a complete
compiler IR.

* Values: `const`, `vreg_read`, `vreg_write`, `mem_read(size)`,
  `mem_write(size)`, `binop(op, bits, a, b)` (add, sub, mul, and, or, xor,
  shl, shr, sar, rol, ror), `unary(neg, not)`, `cmp`, `ite`, `zext`, `sext`,
  `trunc`, `opaque`, `native_call(target, args)`, `vm_enter`, `vm_exit`.
* Control: executed blocks with `branch(cond_symbolic, taken_target)` and
  `goto`; only the taken edge is present in a single-path lift. Merging
  blocks from repeated captures can add `phi` later.
* Native instructions outside VM sessions are kept as annotated disassembly
  (optional Capstone) or raw `(pc, bytes)` when Capstone is unavailable.

Outputs of `vmlift analyze` into an output directory:

| File | Contents |
| --- | --- |
| `report.md` | Human summary: capture stats, segments, candidate VM sessions, clusters, confidence, warnings |
| `analysis.json` | Machine-readable segments, dispatcher/handler PCs, inferred roles, evidence |
| `handlers.json` | Handler clusters, representative summaries, expressions, instance counts |
| `bytecode.jsonl` | Recovered VM-level instruction stream per VM session |
| `ir.jsonl` | Lifted IR for executed VM/native segments |
| `pseudocode.txt` | Best-effort readable rendering of the IR (one path) |
| `graph.json` (optional) | Executed CFG for external visualisation |

Every output includes the capture's manifest hash and warnings, so partial or
gap-containing lifts are not mistaken for complete ones.

### 7.6 L5 — Path exploration (future)

A single capture gives one path. Follow-up options, in increasing effort:

* Re-run the sample in the VM under different inputs or timing and lift each
  capture; merge IR blocks by VIP to grow coverage.
* Use recorded path conditions to identify input-dependent branches and ask
  the DBI tracer to force alternate directions or mutate inputs at chosen
  points (analysis-only, inside the disposable VM).
* Statically locate handler tables and bytecode regions in dumped memory and
  lift cold handlers with the same symbolic engine, then decode bytecode
  statically for complete CFG recovery.

## 8. Worked example (conceptual)

Suppose the tracer records a handler slice:

```
mov rax, [rsi+8]     ; load virtual slot at ctx+8
xor [rsi], rax       ; xor into slot at ctx
add rsi, 2           ; advance context pointer? (concrete)
jmp rdx              ; back to dispatcher
```

Replay gives concrete registers (`rsi = 0x0014f800`, `rdx = dispatcher`).
The symbolic engine sees reads from writable memory at `0x0014f808` and
`0x0014f800` and emits:

```
M[0x0014f800]:8 = var(M[0x0014f800]:8) ^ var(M[0x0014f808]:8)
rsi             = 0x0014f802 (concrete)
terminator      = dispatcher, next handler 0x1400129a0
```

The model-recovery stage notices `rsi` moves by the bytecode length and slots
at fixed offsets are read/written, labels them `VSP`/`VCTX`, and the cluster
becomes template `vxor slot0, slot1; vip += 2`. The IR shows `vreg[0] ^=
vreg[1]` for that VM instruction.

## 9. Limits and failure modes

* **Only executed paths.** Invalid branches, handlers for other opcodes and
  cold code are absent unless captured or lifted statically later.
* **Symbolic addresses unsupported.** If a handler computes a load/store
  address from symbolic VM data, the summary truncates at that instruction.
  Real VMs rarely do this, but obfuscated ones might.
* **Opaque instructions.** SIMD/FPU/hidden-state instructions break symbolic
  continuity; summaries truncate and rely on snapshots. VMs that keep their
  state in XMM registers cannot be lifted in v1.
* **Native-register VM state.** The default model assumes virtual state is in
  memory at handler boundaries. A VM that carries virtual values across
  handlers in native registers needs a symbolic-register mode (planned as a
  refinement if encountered).
* **Self-modifying code.** Trace bytes are authoritative; offline images are
  only used for cold code and rodata. Re-decoding is always from trace bytes.
* **Multi-thread traces.** Lifting is per-thread by default; the trace lacks
  a total cross-thread instruction order. Shared-memory reads are concrete,
  so each thread's path lifts correctly, but causal interleavings are not
  reconstructed.
* **Tracer detection and failures.** Hostile samples can detect or break DBI;
  a failed or partial capture is a capture problem, not something the lifter
  can recover.
* **Performance.** Concrete replay executes every traced instruction; Triton
  handler lifting is done per distinct handler/operand shape with caching,
  not naively per occurrence. Huge captures (tens of millions of
  instructions) may need region limits and a faster replay path later.
* **Readability ceiling.** Without high-level opcode templates, an unknown VM
  produces a long sequence of opaque handler expressions; the main value
  comes as clustering and role recovery improve.
* **Untrusted input.** `trace.bin` is parsed with strict bounds; caps on
  records, payload sizes, per-thread events and memory snapshots guard
  against resource exhaustion. The JSON manifest is schema-validated before
  use.

## 10. Interfaces

Planned CLI (names are provisional):

```
vmtrace validate <capture.vmt>           # manifest + stream + replay checks
vmtrace inspect  <capture.vmt> [--json]  # counts, gaps, threads, regions
vmtrace extract  <capture.vmt> --thread T --from-pc X --to-pc Y -o out.vmt

vmlift analyze  <capture.vmt> [--overlay overlay.json] [-o outdir]
vmlift handlers <capture.vmt> [--json]
vmlift lift     <capture.vmt> --session N [-o outdir]
```

Exit codes follow the sibling `qemu-wintrace` convention: `0` success,
`1` analysis completed with warnings or no VM found, `2` expected error
(invalid package, consistency failure, bad overlay, missing dependency),
`130` interrupted.

Capture backend tools live under `capture/<backend>/` and are run inside the
guest; they are not imported by the host-side packages.

Proposed repo layout (once implementation starts):

```
vmlift/
  docs/                   this design and the format spec
  schema/                 manifest JSON Schema
  examples/               example manifest
  src/vmtrace/            stdlib codec, manifest, replay, validation, inspect
  src/vmlift/             segment, symexec, simplify, cluster, model, ir, emit, cli
  capture/dynamorio/      guest DBI client and build notes
  tests/                  unit + synthetic toy-VM integration tests
```

## 11. Testing and milestones

**Testing layers.**

* **Codec/validator:** round-trip encode/decode of every record type, golden
  binary fixtures, truncated/oversized/malformed records, manifest schema
  cases, count mismatches, ordering violations, replay checks for supported
  and opaque instructions.
* **Trace synthesis for the lifter:** a reference toy VM (small register or
  stack machine) whose handlers are x86-64 code, executed under a concrete
  emulator (Unicorn or a tiny decoder) that emits VMTrace directly. This
  decouples lifter development from the DBI backend and gives exact expected
  semantics to assert on.
* **Handler lifter:** expression tests for each instruction subset, memory
  alias/versioning tests, path-condition tests, simplification laws, cluster
  stability across mutated handler copies.
* **End-to-end:** toy VM program captured first synthetically, then under
  the real DBI backend in a disposable VM; compare recovered IR against the
  known VM program. Real-world samples stay local and are not committed.
* **Robustness:** mutated/corrupted traces must fail with a useful error,
  never hang or crash the interpreter.

**Milestones (exit criteria).**

| ID | Deliverable | Done when |
| --- | --- | --- |
| M0 | Design + trace schema | This document, spec, schema and example manifest are written and reviewed. |
| M1 | `vmtrace` codec + validator | Round-trip and malformed-trace tests pass; replay verifies recorded snapshots on synthetic traces; no third-party deps. |
| M2 | DBI capture backend | A small Windows test program captured under DynamoRIO in a disposable VM yields a validating `.vmt` with snapshots, memory operands and a syscall gap. |
| M3 | Replay + segmentation | L0 replay passes on M2 captures; L1 finds a synthetic VM session and handler slices, with overlay override tested. |
| M4 | Handler symbolic summaries | Triton-backed engine lifts the toy VM handlers to simplified expressions; truncation on opaque instructions behaves as specified; clusters dedupe mutated copies. |
| M5 | VM model + IR | Toy VM program is recovered to expected bytecode/IR and readable pseudocode; `report.md`, `handlers.json` and `ir.jsonl` emitted. |
| M6 | Hardening | Multi-thread capture handled per thread; limits and fuzz cases covered; path-exploration design revisited with real captures. |

## 12. Open questions

1. Which DBI backend gives the least friction for per-instruction memory
   values and register snapshots on Windows x64, and at what slowdown?
   (Validate in M2; DynamoRIO is the working assumption.)
2. Is a Triton wheel available for the host Python on Windows, and does its
   x86-64 semantics cover everything replay needs? (Validate in M1; keep
   `SymEngine` swappable.)
3. How should the overlay format be versioned so users can share VM role
   annotations without leaking addresses from private samples?
4. When native registers carry virtual values across handlers, should the
   default symbolic state grow to include non-address GPRs, or should the
   segmenter extend handler boundaries to include the dispatcher?
5. For path exploration, is DBI-assisted alternate-branch forcing acceptable
   inside the disposable analysis VM, or is static handler discovery from a
   memory dump the better second step?

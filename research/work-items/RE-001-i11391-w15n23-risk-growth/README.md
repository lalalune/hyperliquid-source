# RE-001 #11391 / #3929: cold inlining of risk event-vector growth

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component allocation: risk for the calibration caller; published Rust allocation
code for both compared helpers. New packet only, independent MIT harness using
the installed Rust standard library under its existing MIT/Apache-2.0 terms.
No first-party coverage, numerical completion credit or acceptance gate claimed.

## Result

A controlled rustc 1.95.0 object-build pair changes only LLVM's
`-inlinecold-threshold`, from 0 to 100. Both complete growth bodies match at
100 after normalizing exactly two four-byte relocation operands. Neither
matches at 0. This identifies a reproducible local inlining distinction,
**not the original node's flag value**, LTO mode or complete dependency closure.

| ELF VA interval | Role | Threshold 0 | Threshold 100 |
|---|---|---|---|
| `0x59630a0..0x5963104` | calibration, 696-byte risk event rows | 48 B, extent mismatch | 100 B, relocation-operand match |
| `0x5963260..0x59632c4` | uncovered holdout, 648-byte rows | 48 B, extent mismatch | 100 B, relocation-operand match |

Raw equality is false for both positive comparisons. No instruction insertion,
byte transplantation, body truncation, padding or arbitrary opcode masks occur.
The match covers the entire FDE, including the allocation-error tail. It is a
comparison of a standard-library instantiation, not recovered private event types.

## Selection and ownership

The initial checkout had an untracked prior packet. It remains untouched and
excluded from this commit; the branch was retained as instructed. `selection.json`
records HEAD and the supplied coordinator snapshot, and the precise inventory
row used as a lead. Both snapshots' root registry plus every declared shard were
checked: neither selected interval overlapped a registered window. No fetch,
pull, shared file edit or historical-object dependency is part of replay.

Risk ownership of the calibration is supported by the prior event-growth packet
`RE-007-node115-nested-key-iterator-source/event-growth`, not adjacency. Replay
checks actual call instructions at `0x5a180c1` and `0x5a18481`, GOT slot
`0x64e5a28`, and its RELATIVE relocation to `0x59630a0`. Earlier semantic work
on event growth is acknowledged, not claimed again. The holdout is a shared
allocator-family test; its private caller/component ownership is unresolved.
A byte-template scan found its size/alignment constants; complete FDE bounds
were then independently checked. Template membership alone is not a boundary.

All coordinates are original ELF virtual addresses. Every replay hashes the
full target before parsing and checks both complete FDE extents. The source
files are new and have no dependencies on registered/shared Rust sources.
No existing pinned source, manifest or evidence is changed.

## Observations and inference

Both target wrappers load capacity from +0, pointer from +8, choose
`max(4, 2 * capacity)`, call `0x5963650` with alignment 8 and the respective
row size, check a returned error tag, then store pointer and capacity on success.
The error branch calls through `0x64df498` (RELATIVE addend `0x141e264`).
The length field is untouched in these growth helpers. Target disassembly,
full bytes, hashes, caller edges and candidate relocations are in
`observations.json`. Source `Vec::push` independently instantiates the published
standard-library helpers; `append_row` and `holdout` themselves are harness
entry points, not claimed target functions.

Threshold 0 retains `grow_amortized` out of line. Threshold 100 inlines that
layer into `grow_one`, retaining `finish_grow` out of line. The alignment-one
17-byte ballast type prevents specializing away alignment/size arguments.
This source-context dependency is essential: a homogeneous alignment-eight
harness produced a 94-byte positive-threshold body, and a single locally
instantiated row type produced 88 bytes. Thus the result cannot uniquely infer
a build flag without the original monomorphization/codegen context.

The two permitted masks are offsets `[54,58)` (ELF `R_X86_64_PLT32`, addend -4,
source symbol `finish_grow`) and `[96,100)` (`R_X86_64_GOTPCREL`, addend -4,
source symbol `handle_error`). Replay requires these exact relocation records
and checks the target direct destination/GOT slot separately. This establishes
operand roles, **not callee identity**. The target `finish_grow` FDE is 233 bytes;
the candidate helper is 175 bytes. Both full bodies are retained. Allocator
binding, error-handler identity, helper closure, whole-ELF layout, linked CFI,
other callers and original Cargo graph remain gaps.

## Holdout and exploration disclosure

`prediction.txt` was written before compiling the 648-byte-row instantiation.
The 0/100 pair and alignment ballast were frozen after calibration; no source
or flag tuning followed the holdout comparison. This is a configuration holdout,
not blind source recovery: the template scan had exposed its growth shape and
size/alignment. Both final variants were rebuilt twice from identical source.

`exploration.json` retains full relevant function bodies and relocations from
all exploratory builds. These attempts are not additional coverage:

- `3.o`, `s.o`: opt-level 3 versus s, u64 ballast, no holdout; growth bodies
  43 versus 55 bytes. Neither matches the calibration.
- `off.so`, `thin.so`: same u64-ballast source, opt3, CGU16, cdylib, LTO off
  versus thin; both retain 43-byte growth bodies. LTO did not discriminate.
- `cold-0.o`, `cold-1000.o`: u64 ballast and
  `-inline-cold-callsite-threshold=0/1000`; both retain 43-byte bodies.
- `inlinecold-{0,50,100,150,225,1000}.o`: u64 ballast, the final knob;
  0/50 give 43 bytes, 100 gives 94, 150/225/1000 inline further (187 bytes
  for the 696-byte type). Those negative bodies remain recorded.
- `final-{0,100}.o`: u8 ballast (precompiled library instantiation), no holdout;
  38/88 bytes. `pair-{0,100}.o`: 17-byte ballast, no holdout; 48/100 bytes.
- `holdout-{0,100}.o`: final three-type source, 48/100 bytes.

All object exploration commands used the common `FLAGS` in replay.py, replacing
opt-level for s, adding the named LLVM option, and choosing an output filename.
For linked explorations replace `--crate-type=lib --emit=obj` with
`--crate-type=cdylib`, CGU1 with CGU16 and add `-Clto=off/thin`. To reconstruct
an earlier source, remove the final holdout function and replace the ballast
`Vec<[u8;17]>` and value type with the stated type. These preliminary comparisons
motivated the experiment; they do not prove any node-wide configuration.

## Replay and controls

From repository root, no required arguments, no network:

```sh
python3 -B research/work-items/RE-001-i11391-w15n23-risk-growth/replay.py
(cd research/work-items/RE-001-i11391-w15n23-risk-growth && sha256sum -c MANIFEST.sha256)
```

Requires installed Rust 1.95.0, Python, pyelftools and Capstone; exact observed
versions are in `tools.json`. Common flags are edition2021, opt3, overflow
checks enabled, CGU1, panic unwind, generic default x86-64 target. The final
experiment emits objects, not a linked node; it has no Cargo dependencies.
Replay creates private temporary directories inside this packet, removes them,
and never updates saved observations. Only newly compiled Rust tests execute;
the target is read statically, never executed or emulated.

Each regime passes two tests. The growth/content test exercises 12 initial
capacities, 129 appends per type, every retained field, empty/full/spare-capacity
transitions and safe `try_reserve(usize::MAX)` failure preserving pointer,
capacity and contents. The layout test checks the last valid and first invalid
size for both row strides. The wrong-payload source mutation fails the same
suite with exit 101. Invalid Vec pointers and allocator-null execution are not
tested; valid owned Vec storage is a precondition.

For each positive body, the comparator rejects all 736 non-relocation single-bit
mutations, shorter/longer bodies and the wrong-stride ballast. Separately, all
64 single-bit changes to its two target call operands fail destination checks,
without relying on the full-artifact hash guard. These are evidence-corruption
controls, not execution of corrupted target code.

The root replay and two isolated absolute-path replays compare full raw emitted
function bytes and relocation records against the saved observations using
Python equality, independently of crate hashes. Each isolated root contains
only this packet's replay/source/tests/observations and the authenticated artifact
at its normal relative path. No shared sources, Git objects, registry or other
packet is available. `path-check.json` and the two logs retain the results.
To repeat: copy those four packet files and the artifact into two fresh roots
with different absolute path lengths, then invoke each root's replay from that
root. Compiler path remapping is explicit in replay.py.

## Validation and remaining work

`make doctor verify` passed before work. `make reproduce` passed; its log is
retained because the inventory row and template scan were used in selection.
Root replay, both isolated replays, manifest verification and `git diff --check`
were run. Final repository verification is recorded in `checks.log`. No full
unsharded test, registry update, generated catalogue change or gate claim is made.

The substantive result is two complete, previously unregistered standard-library
growth-body comparisons with a rejecting paired configuration and an uncovered
holdout. Exact raw equality and full allocator/helper closure remain unproven.
Next resolve why target finish_grow is 233 bytes versus this compiler recipe's
175 bytes, while preserving the original allocator/error-binding differences.

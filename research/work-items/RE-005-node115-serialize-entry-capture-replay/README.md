# RE-005: why node #115's `serialize_entry::<str, str>` is 219 B, not the 16-unit rebuild's 222 B

- Component ID: RE-005 action wire format (issue #3912). Scope is the MessagePack no-op path of node #115:
  `serde_core::ser::SerializeMap::serialize_entry::<str, str>` for rmp-serde 1.3.0
  `MaybeUnknownLengthCompound` at VA 0x41b1ac0, its two `rmp::encode::write_str` callees at 0x41c6110 and
  0x41c6610, and its caller `TaggedSerializer::serialize_unit_struct` at 0x471c040.
- Target release and full SHA-256: node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, at `artifacts/node/115/hl-node`.
- Source and reference: RE-005-node115-action-serialize-dispatch supplies `action_serialize.rs`,
  `entry_context.rs` and `build.sh`. The dependency lockfile is the RE-005-node115-wave20-rmp-serde-a-census
  harness: serde 1.0.229, rmp 0.8.14 and rmp-serde 1.3.0. The toolchain is rustc 1.95.0 (59807616e 2026-04-14)
  with its own LLVM 22.1.2. The node's `.comment` shows this same rustc and LLD 22.1.2.
- Claim status:
  - Observations: the IR attributes, the replay fidelity, the replay byte matches and the sweep.
  - Inference: the property node #115's codegen unit relied on.
  - Unresolved: how the node's build produced that property.
- Scope included: the one capture attribute behind 0x41b1ac0's extra reload, five IR replays, and a 29-build
  sweep.
- Scope excluded:
  - No new byte windows. The dispatch packet already registers 0x41b1ac0, 0x471c040 and the write_str windows.
  - No unmodified rustc build reproduces 0x41b1ac0, 0x471c040 and both write_str together.
  - ReassessFees 0x46d72c0 is not addressed.

## Reproduce

The commands below run from the repository root on Linux x86-64 with rustup toolchain 1.95.0, offline.
They only read the node; nothing executes it.

```sh
d=research/work-items/RE-005-node115-action-serialize-dispatch
p=research/work-items/RE-005-node115-serialize-entry-capture-replay
bash $d/build.sh work/re005-action-serialize/build    # makes build/1 (16 units) and build/ctx-1 (5 units)
python3 $p/verify.py                                    # static checks against node #115 (no build needed)
python3 $p/verify.py --build-dir work/re005-action-serialize/build   # re-derive IR rows and all replays
bash $p/sweep.sh work/re005-action-serialize/build      # rewrite sweep.tsv and sweep_ir.tsv (29 builds)
python3 $p/verify.py --generate --build-dir work/re005-action-serialize/build   # rewrite records.json
```

- `replay.py` and `ir_probe.py` use `$(rustc +1.95.0 --print sysroot)/lib/libLLVM.so.22.1-rust-1.95.0-stable`
  through its C API. That is the LLVM rustc itself runs. The system `llvm-dis` (LLVM 18) rejects this
  bitcode with "Unknown attribute kind (102)", and nothing was downloaded.
- `replay.py` parses a module's `-Csave-temps` `*.thin-lto-after-import.bc`, which is the input of rustc's
  ThinLTO post-link step.
  - It may apply one edit: `--captures-none SYM:ARG` or `--define SYM`.
  - It runs `thinlto<O3>` with rustc's tuning options: loop unrolling, interleaving and vectorization, SLP and
    merge-functions.
  - It sets the LLVM options rustc sets: `-mergefunc-use-aliases`,
    `-preserve-alignment-assumptions-during-inlining=false`, `-import-cold-multiplier=0.1`,
    `-generate-arange-section`, `-trap-unreachable` and `-no-trap-after-noreturn`.
  - It emits an x86-64 PIC object.
  - The C API cannot enable function or data sections, so `assign_sections` gives each function and global
    the unique section LLVM would name. Cold functions get `.text.unlikely.`. Mergeable constants are left in
    their shared sections.
- `verify.py` writes transient objects under `work/re005-capture-replay/`.
- All 21 after-import bitcode digests are in `records.json`. build.sh's second builds, `2` and `ctx-2`, give
  identical bitcode, so the replays do not depend on which build is used. For example, cgu.07 is `0ad40ff5…`.

## Evidence

### Node #115 bytes

Node #115 0x41b1ac0 has a 219 B FDE without an LSDA.

- It tests the compound's `Option` niche at +0x21 (`cmp rax, [rsi]; jno`).
- On the known-length path (`None`):
  - It calls write_str 0x41c6110 at +0x30.
  - It checks `cmp rax, 2` at +0x35.
  - It goes straight to the value write at +0x65 (0x41b1b25), with no second look at the niche.
- On the buffered path (`Some`, compound pointer in `rdi`):
  - It calls write_str 0x41c6610 at +0x46.
  - It re-checks `cmp qword ptr [r14], r13` once, at +0x60 (0x41b1b20).

The 16-unit rebuild's 222 B body re-checks the niche twice. It also re-checks on the known-length path after
the key write. `verify.py` counts that instruction with capstone: two in the rebuild, one in the node and one
in the R1 replay.

### IR attributes (`ir_probe.py`; save-temps stages input, after-import and after-pm)

| Build | serialize_entry unit | write_str::<Vec<u8>> in that unit | writer arg in serialize_entry's unit after-pm | compound arg after-pm |
|---|---|---|---|---|
| 1 (16 units) | cgu.07 | `available_externally` import, no `captures` attribute | declaration, no `captures` | no `captures` |
| ctx-1 (5 units) | cgu.2 | local definition | `captures(none)` (inferred post-link) | `captures(none)` |

In build 1, write_str::<Vec<u8>> is defined in cgu.03. Its writer argument has no `captures` attribute
before linking. It gains `captures(none)` only in cgu.03's own post-link pipeline, on the exact definition.
cgu.07 never sees the attribute (observed rows). This fits LLVM's rules: function-attrs does not infer
attributes for a non-exact `available_externally` copy, and the thin link does not propagate `captures`.

Before linking, cgu.03 declares write_str's callees without `captures` on the writer:

- write_marker::<Vec<u8>>, defined in cgu.05;
- Vec::<u8>::extend_from_slice, defined in cgu.11.

cgu.11 in turn declares do_reserve_and_handle without it, although do_reserve_and_handle's own cgu.04 infers
`captures(none)` before linking (records.json `callees`).

`rmp::Marker::to_u8` is `#[inline]` in rmp 0.8.14 (src/marker.rs:98). It is an internal copy defined only in
cgu.05, the unit holding write_marker, and cgu.03 calls cgu.05's promoted copy `….llvm.9493609384994940943`.

### Replays of build 1 (records.json `experiments`)

| Replay | Edit | serialize_entry | Matched among the 10 profiled node functions |
|---|---|---|---|
| R0 | none (rustc's own cgu.07) | 222 B | 8; not 0x41b1ac0, not 0x46d72c0 |
| R1 | `captures(none)` on write_str::<Vec<u8>> arg 0 in cgu.07 | 219 B | 9; adds 0x41b1ac0 |
| R2 | `captures(none)` on write_str::<&mut FallibleWriter> arg 0 in cgu.07 (control) | 222 B, same bytes as R0 | 8 |
| R3 | R1's edit in every module that mentions write_str::<Vec<u8>> | 219 B | 9 |
| R4 | write_str::<Vec<u8>> turned from an `available_externally` import into an external definition in cgu.07 | 219 B | 9 |

- R4 also emits write_str::<Vec<u8>> from cgu.07. That body is 532 B and relocation-qualified against node
  0x41c6610.
- In R1, R3 and R4, 0x41b1ac0 (219 B), 0x471c040 (283 B), both write_str (1,270 B and 532 B), write_map_len,
  `MaybeUnknownLengthCompound::end`, do_reserve_and_handle, `Action::serialize` and
  `ValidatorL1StreamAction::serialize` all match together. Every match is relocation-qualified per
  `tools/byte_progress.compare`.
- Only ReassessFees 0x46d72c0 stays unmatched. It is a separate, known gap of the dispatch packet.
- The R1–R4 serialize_entry bodies are identical (same SHA-256).

### Replay fidelity (records.json `fidelity`)

Every module of both builds was replayed unedited and compared with rustc's own object: 148 of 148 functions
in 16 modules, and 148 of 148 in 5 modules, are equal. Equal means all of the following:

- the same section name;
- the same bytes outside the 4-byte relocation fields;
- the same relocation offsets and kinds, with the three GOTPCREL flavours 9, 41 and 42 as one kind;
- the same targets: named symbols with equal addends, or for section symbols the same referenced bytes and
  inner relocations.

Two differences are tolerated and explained:

- rustc emits `R_X86_64_GOTPCREL` where the C API's target machine emits `REX_GOTPCRELX`.
- Jump tables sit in `.rodata` rather than `.rodata.<function>`, because the C API cannot enable
  `-ffunction-sections`.

Three corruption controls run on `ApproveAgent3Action::serialize` (cgu.00), and the comparator rejects each:

- a flipped body byte;
- an addend shifted by one;
- a changed byte in a referenced constant.

### Sweep (`sweep.sh`, `sweep.tsv`, `sweep_ir.tsv`; records.json `sweep`)

The sweep covers 29 builds:

- `-Cllvm-args=-import-instr-limit=N` for N in {0, 10, 30, 50, 70, 100, 150, 200, 300, 500, 1000, 3000},
  for both sources, the main source at 16 units and the entry-context source at 5;
- both sources with no `-Ccodegen-units`;
- `-Clto=fat` at 16, 5 and 1 units.

Results:

- serialize_entry matches 0x41b1ac0 only in ctx5 with N ≥ 50 (9 builds). Its caller then compiles to 241 or
  395 B, and write_str to 536/1,271 or 552/1,292 B.
- serialize_unit_struct matches in 3 builds, and both write_str in 8 (main16, N ≥ 70).
- No build matches all three.
- In all 26 ThinLTO builds, serialize_entry is 219 B exactly when its compound argument ends up
  `captures(none)`, and 219 B exactly when it matches the node.
- Fat LTO matches none of them.

### Layout readings that each rule out one natural route (unresolved)

Two premises underlie both readings:

- Premise 1: rustc emits a codegen unit's upstream items in symbol-name order. The dispatch packet finds 0
  descents in 275 adjacent pairs of the two builds' objects.
- Premise 2: LLD keeps each object's sections contiguous. Node #115 has a single `.text`.

(a) Imported attribute, as in R1 and R3. To infer `captures(none)` before linking, write_str::<Vec<u8>>'s
defining unit would need write_marker::<Vec<u8>>, as well as extend_from_slice and do_reserve_and_handle. That would put an `#[inline]` `Marker::to_u8` copy in that
unit, after write_str in name order (`_ZN3rmp6marker…` sorts after `_ZN3rmp6encode3str…`). In the node, though:

- Both write_str bodies call 0x3d52310 (`e8` at +54 in 0x41c6610 and +289 in 0x41c6110), where rustc's objects
  call cgu.05's `to_u8` copy.
- 0x3d52310 lies 4.7 MB before them.
- Its 78 B body is raw-equal to the rebuild's cgu.05 copy.

(b) Definition in serialize_entry's unit, as in R4 and ctx-1. 0x41c5410 lies between 0x41b1ac0 and the
write_str bodies.

- It has the default `Visitor::visit_u8` shape (dispatch `is_visit_u8`), and the registry labels it
  `_ZN10serde_core2de7Visitor8visit_u8…`.
- That name sorts before serialize_entry's `_ZN10serde_core3ser12SerializeMap…`, so one unit cannot hold both
  in this order.

Inference: node #115's serialize_entry unit compiled against a write_str::<Vec<u8>> whose writer it could treat
as `captures(none)`. R1, R3 and R4 show this is sufficient for the node's bytes, and the sweep shows rustc's
size tracks it. Both routes that produce it in a rustc build conflict with a layout reading, so one of the
premises, or a label, fails near 0x41b1ac0, or a third route exists.

## Implementation and comparison

There is no new Rust implementation. `replay.py`, `ir_probe.py` and `verify.py` are new MIT code. Comparisons
use `tools/byte_progress.compare` with only the recorded 4-byte relocation fields masked.

Raw results are in `records.json`:

- the R0 and R1 serialize_entry bodies and the R4 write_str body, as hex with relocations;
- the `to_u8` body;
- profiles, IR rows, fidelity counts, digests and the sweep summary.

## Results and limitations

- Not resolved: a source-level build arrangement that rustc turns into the node's state.
- Not resolved: which premise fails. R1–R4 edit rustc's input; they are diagnostics, not a reconstruction.
- No byte window or progress gate is requested.
- Next question: does premise 1 hold around 0x41b1ac0–0x41c6610? A check could use windows whose upstream
  names are unambiguous on both sides of 0x41c5410. If it holds, look for a third route that gives
  serialize_entry's unit a `captures(none)` writer on write_str::<Vec<u8>>.

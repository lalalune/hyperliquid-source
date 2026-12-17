# RE-010 #3925: lower vault creation split helper and its value niche

- Component: vaults, creation ownership; dependency body comparison.
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `862c4a7a05510618ba224eb43b805464bcd01158`. New code/evidence: MIT.
- Scope: complete `0x1caf870..0x1cb0885` FDE and its direct vacant-entry
  caller. No target execution, full vault type, authorization or gate claim.

## Missing proof and overlap

The previous worker commit `84426d106` compares the lower creation vacant-entry
helper `0x26de670`, but leaves its split dependency `0x1caf870` unmeasured.
This packet closes that **body comparison** gap. It does not repeat the parent
comparison or the row-image work in `c946c2cc7`. The registry at the base has no
window for this split function. Both cleanup twins `0x1c5b680` and `0x26ade80`
already have Vault drop comparisons in `RE-008-alt-vault-oracle-meta`; their
identity is not new credit here. The seed catalogue is empty; real `.eh_frame`
FDEs, not seed proximity, supply the bounds.

An initial fresh build of the previous `l1map_operations_sweep27` probe had no
4,117-byte function. Its 184-byte `(L1Map<u64,u64>, [u64;19])` value produced a
4,092-byte split body, with different register allocation and a large integer
niche. This negative result motivated the new probe, not extra byte masks.
The target uses the qword sentinel **3**, including `mov ecx,3` at `0x1cafa1c`
and `cmp r12,3` at `0x1cafa34`. A value with a three-variant u64 enum and 176
opaque trailing bytes reproduces the complete body. This is evidence for a
compatible layout/niche, **not identification of the original enum or fields**.

## Independent Rust and comparison

`src/bin/split.rs` defines a 184-byte, alignment-eight layout stand-in, with an
out-of-line destructor that only passes its argument to `black_box`. It reuses
the repository's MIT L1Map and operation-generation macro to instantiate
Rust's `BTreeMap::VacantEntry::insert_entry` split helper with 20-byte keys.
The dummy destructor is intentionally not a Vault destructor implementation.
Neither this probe nor the captured node is executed.

Replay builds the probe twice in fresh ignored directories using Rust 1.95.0,
release ThinLTO, overflow checks, `-Csymbol-mangling-version=v0 -Csave-temps`,
`cargo --offline --locked --jobs 2`. `Cargo.lock` pins real cached dependencies.
Both source bodies, relocation descriptions and exception tables must agree.
`observations.json` pins compiler identity, source/parser hashes, original
FDE/LSDA coordinates, complete body hashes, CFG edges and compact raw witnesses.

Denominator: **one complete 4,117-byte FDE**, fully decoded into 821 instructions.
All **3,821 nonrelocation bytes** and the **132-byte LSDA** equal fresh compiler
output. The only masks are **74 actual four-byte object relocations** (296 bytes).
Every operand is resolved and checked, including source constants and Rust
source locations. This is relocation-qualified body agreement, not raw linked
identity, transitive equivalence or first-party vault byte credit. The report's
`raw_equal_bytes` compares against object code with unresolved relocation fields.

Resolved imports include `memcpy`, `memmove`, and `_Unwind_Resume`; allocation
reaches `0x6355830`, deallocation `0x635de30`, and all seven value cleanup edges
reach `0x1c5b680`. Error destinations and source locations are retained separately
from instruction equality. These helpers, the original destructor and allocator
are not replaced by the probe, nor compared transitively in this packet.

## Ownership evidence

All addresses are linked ELF virtual addresses. The checked call at `0x26de6ce`
passes RDI = caller RSP+0x40, RSI = RSP+0x20, RDX = RSP, RCX = R15,
R8 = R14 and R9 = R14+0x34. The first is the returned leaf handle; this is an
internal call of the previously compared vacant-entry helper, not the original
creation frame itself. Replay checks all six setups and the unique direct edge
within that caller's complete FDE.

The split function reserves 0x488 stack bytes after six register pushes. Its
entry copies 0xb8 value bytes into its frame. The node length is at +0x8ce,
and the initial capacity test is 11. The full Rust comparison covers the
non-full leaf, split propagation, root growth, assertion and cleanup paths;
this is static code coverage, not runtime branch coverage.

Normal-result stores at `0x1cafa46/49/4d` and `0x1cb0660/68/71` write offsets
0, 8 and 16 through the saved incoming result pointer. Both converge on the
sole normal return `0x1cb0686`. Thus the direct handle image is 24 bytes,
occupying `[caller rsp+0x40, caller rsp+0x58)`. No conclusion that owned tree
pointers cannot alias another caller object follows from that footprint.

## Reproduce and controls

From repository root, with cached dependencies, Python, Capstone and rustc 1.95:

```sh
python3 -B research/work-items/RE-010-i3925-vaults-ownership-split-niche/replay.py
(cd research/work-items/RE-010-i3925-vaults-ownership-split-niche && sha256sum -c MANIFEST.sha256)
```

Replay derives all paths from its own location and writes only ignored build
files. No arguments are needed. `--record` explicitly refreshes observations
for authoring; ordinary replay compares them without rewriting tracked files.
Only the local `split` crate disambiguator in source-symbol spellings is ignored
when comparing reports across checkout locations; no additional code bytes or
operand identities are masked.

The authenticated original is the positive control. **4,037 independent
in-memory negative controls** reject every unmasked body byte (3,821), every
relocation field (74), every LSDA byte (132), all caller setups and the edge (7),
both one-byte FDE extent changes (2), and a drop edge redirected to another valid
executable FDE (1). These checks do not use the image hash to reject mutations.
No artifact bytes are patched on disk. All capacity tests and copy lengths are
inside the exhaustive nonrelocation-byte controls.

## Results and limitations

Exact checks/results and tool versions are in `offline.log`. `make doctor verify`
and `make reproduce` ran; the latter is required because comparison resolves
source-location and assertion data. Full suite/catalogue are coordinator-owned.
No existing source, evidence, shared registry or acceptance gate is changed.

Assumptions: ordinary SysV ABI, valid/disjoint owned objects and normally behaving
external helpers. The stand-in proves compatible code generation, not the
application value's semantics. Data ownership, destructor semantics, allocator
behavior, unwinding and creator authorization remain unresolved transitively.
Next: connect the already compared real Vault destructor to these seven cleanup
edges with field-level ownership evidence before claiming creation noninterference.

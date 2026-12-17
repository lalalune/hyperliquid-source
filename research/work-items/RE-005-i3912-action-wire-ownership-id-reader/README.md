# RE-005 #3912: close the delayed-action ID reader's placed code and data

Component: action-wire. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `b2ebe0cd1d76501f989f9c9251794657670d54b6`.
Static inspection and source-only tests; captured code is never executed or
emulated. New checks are MIT. No shared edits, catalogue updates or gate requests.

## Missing proof addressed

The earlier `RE-002-node115-elf-json-struct-readers` packet already recovered
`DelayedActionId { height: u64, tx_index: usize }` and its full 1,950-byte reader.
Its registered compiler body has 1,726 equal bytes and 58 unplaced four-byte
relocations. Its read.rs location permits a 597-to-570 line adjustment and only
checks a path suffix. The delayed-envelope ownership packet binds this reader
to the envelope's `id` field but does not close that source/data comparison.

This packet closes **all 1,950 reader bytes under explicit call placements** and
checks complete data objects and string pointees from a fresh source build,
including exact location paths and line numbers without a version adjustment.
It does not discover a new reader or add 1,950 previously unmeasured bytes.
Callee implementation identity remains separate from these placements.

The seed catalogue has no inferred-address items. Component and byte catalogues,
prior #3912 branches (including the pending name-reader and EVM-newtype packets),
and latest upstream source were inspected. A final successful fetch reached
`c67d23669`; 1,571 intervening paths and relevant README additions were checked.
No new ID-reader packet was found, and its latest registry entry still contains
the same unplaced source hash. The shared scanner and the JSON Action dispatcher
are excluded because prior work already covers them.

## Original evidence

All addresses are original ELF VAs. Both `.eh_frame` and `.eh_frame_hdr` establish
`[0x1e5d850, 0x1e5dfee)`, file offset `0x1e5c850`, SHA-256
`02e6f49dd174024f2feb5706866322f8434f983516b53161ccd22afe3e198844`.
Replay decodes the complete extent, requires all 96 direct CFG branches to land
on internal instruction boundaries, and retains its 38 calls. The enclosing
DelayedAction FDE calls it at **0x1f5b152** (map) and **0x1f5b947** (sequence).
This is a bounded parent scan, not a global or indirect-caller census.

Selected instruction evidence connects the recovered schema to the envelope:

- `0x1e5dbbc..0x1e5dbd4` compares the six bytes of `height`;
  `0x1e5dc30..0x1e5dc40` compares all eight bytes of `tx_index`.
- The respective duplicate guards use stack locals +0x40 and +0x38.
  Successful values call `0x1d772e0` (u64) and `0x1d77620` (usize), in both
  map and sequence paths. Those unsigned-reader roles have separate prior
  source-backed evidence in `RE-002-node115-json-number-visitors-link`.
- Map completion checks missing height before missing tx_index at
  `0x1e5dda7..0x1e5ddc6`. Unknown fields take `ignore_value` at `0x1e5dcaa`.
- Successful native output stores height at +8, tx_index at +16, and result
  tag 0 at +0 (`0x1e5d96c..0x1e5d979`); error tag 1 uses +8 for its error.
  This is the reader result ABI, not the envelope's final native field offsets.

`observations.json` retains compact original instruction bytes, full extent hash,
complete CFG and call lists, parent xrefs and diagnostic-object bytes.

## Source comparison and its assumptions

`probe/Cargo.toml` reuses the existing MIT multi-reader harness via a relative
binary path; it does not copy inferred source or change that harness. The chosen
ID struct has concrete scalar fields, with no stand-in fields. Other harness
types preserve generic call boundaries and are not compared or credited here.
`inputs.json` pins the reused harness and vendored serde_json source files.
The lock pins serde 1.0.229 and vendored serde_json 1.0.152. Neither choice proves
the node's unique original dependency revision.

Rust 1.95.0, opt-level 3, overflow checks, ThinLTO, 16 codegen units and v0 symbols
reproduce the original 1,950-byte source hash
`5797993b865045e5f1d56f9cb896b9b9385f2956ed61d5c55f709409b37475de`.
A compiler path remap gives serde_json its observed original build prefix;
no source line or post-build bytes are patched. Two fresh builds agree.
The harness is **compile-only** (`-Clinker=true`): it has no allocator definition
for linking a runnable node. Separate synthetic tests use the standard allocator.

All 58 actual PC32/PLT32/GOTPCREL relocation records have addend -4. Applying
`S + A - P` gives 1,950/1,950 equal bytes, versus 1,726 raw-equal bytes. No masking,
truncation, padding or target-byte transplantation occurs. `call-roles.json`
retains the prior MIT model's semantic roles; replay checks every fresh demangled
callee symbol against them. Call addresses are explicit original placements,
not independent predictions or reconstructed callee bodies. Five GOT slots are
checked through their target RELATIVE relocations. These assumptions also apply
to formatter and unwind calls; the result is not whole-function dependency closure.

Seventeen data-reference fields resolve to 13 distinct objects/pointees totaling
364 bytes (this is not a registry coverage denominator):

- `height`, `tx_index`, and the complete missing/duplicate-field format programs;
- the two-word `struct DelayedActionId with 2 elements` descriptor and its
  complete 38-byte text;
- the complete Expected vtables at `0x6420058` and `0x64247d0`, including size and
  alignment. Their formatter pointers are bound to FDE starts `0x5c4f180` and
  `0x2773870` with source Expected::fmt roles; formatter bodies remain unclosed;
- three complete 24-byte panic locations at `0x64229e8`, `0x6424440`, and
  `0x6424458`, with complete 60-byte read.rs and 58-byte de.rs paths. Source
  and target scalar fields agree exactly, including read.rs line 570 column 9.

Pointers are resolved using ELF relocation records on both sides. The listed
extent includes scalar table bytes plus explicitly placed pointer words; it does
not imply identity of all reachable code or original linker choices.

## Replay and validation

From repository root, with no arguments or network access:

```sh
python3 -B research/work-items/RE-005-i3912-action-wire-ownership-id-reader/replay.py
```

Replay locates the repository through its own path, builds twice in temporary
ignored `work/` directories, checks source and target hashes, runs corruption
controls and three source Rust tests, then removes its temporary builds. Maximum
two build jobs. `--record` explicitly regenerates original observations; normal
replay never updates packet files. Requirements: Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, GNU c++filt/binutils 2.42, cached locked dependencies and Rust
1.95.0 (`59807616e`, 2026-04-14).

Controls bypass the ELF digest gate: one bit flip at **each of 1,950 body bytes**,
16 data flips, 11 relocated-pointer shifts, two changed FDE ends, and start /
last-byte / exclusive-end ownership. Rust tests cover map/sequence equivalence,
zero and unsigned width boundaries, both missing/duplicate fields, escaped keys,
unknown nested values, short/long sequences, negative/overflow/floating/null/
string values, and every proper prefix of valid records. These are source tests,
not native differential execution. Checks stay active under Python `-O`.

Exact outcomes and initial failures are retained in `validation.txt` and the
compact machine-readable comparison. Normal replay passes from repo root;
optimized replay is also checked from `work/` to test path independence.
`make -j2 doctor verify`, `make -j2 reproduce`, and `git diff --check` are the
repository checks. Full suite/catalogue integration remains the coordinator's job.

## Remaining gaps

Full helper bodies, formatter bodies, unwinding/LSDA, allocator behavior, all
indirect callers, the second envelope instantiation and complete wire acceptance
remain open. No complete node, component identity or gate advancement is claimed.
A useful next question is independently rebuilding the shared `0x1d92520` cleanup
callee reached on four unwind paths, instead of only assigning its prior role.

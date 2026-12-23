# RE-008 #3928. What counts towards the 1,000-validator limit?

**Component** `staking`, Linux x86-64 hl-node #115. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `979e2fa219541d989738686f494d3d5c00d0d557`.
This is a behavioral comparison with independently authored Rust.
The existing RE-008-i3928-lifecycle-body-emulation used small rings and
explicitly excluded the validator cap and tree representations. Here the
registration and removal arms see three populated B-trees at once. The
implementation under test is unchanged.

## Reproduce

Run from the repository root with Python 3.12.14 and Rust 1.95.0. The
retained log used Darwin 25.6.0 arm64, rustc 59807616e, LLVM 22.1.2,
cargo f2d3ce0bd, and the locked crate's default test profile. The ELF is
read and interpreted by `tools/x86_115.py`. Only authored Rust tests execute.

```sh
p=research/work-items/RE-008-i3928-pair23-A-staking-behavior
shasum -a 256 -c "$p/inputs.sha256"
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
CARGO_TARGET_DIR="$PWD/work/paired23/tasks/3928-A/target" bash "$p/replay.sh"
```

The script checks the original ELF digest, exact FDE starts, lifecycle
slot 0x64e7f10, profile primitive slot 0x64e9650 and four related slots
through the existing lifecycle check. It regenerates and compares every
field in `vectors.tsv`. To regenerate the file explicitly, run
`python3 -B "$p/emulate.py" --write`. The script copies the staking library,
Cargo.toml, Cargo.lock and the new test into an isolated directory, links
the same local dependencies, then runs `cargo +1.95.0 test --offline
--locked --quiet --manifest-path <copy>/Cargo.toml --test lifecycle_tree_cap_115`
with one build job. Source mutations are confined to that temporary copy.
The only new Rust file is `src/node115-staking/tests/lifecycle_tree_cap_115.rs`.

## Evidence

All addresses below are ELF virtual addresses, end exclusive. The FDE
for the lifecycle body spans `0x3c3d480..0x3c3f412` (8,082 bytes).
The log records 21 reached instruction encodings and 31 entered FDEs,
including the entry itself. These are bounded observations. Inspect the
same regions with GNU objdump (used 2.47.20260726).

```sh
elf=artifacts/node/115/hl-node
objdump -Mintel -d --start-address=0x3c3d480 --stop-address=0x3c3f412 "$elf"
objdump -Mintel -d --start-address=0x3518940 --stop-address=0x3519590 "$elf"
objdump -Mintel -d --start-address=0x3cca750 --stop-address=0x3ccabaf "$elf"
objdump -Mintel -d --start-address=0x3708660 --stop-address=0x37087ad "$elf"
objdump -Mintel -d --start-address=0x37c8560 --stop-address=0x37c877c "$elf"
```

Inputs use the lifecycle packet's ABI (rdi output, rsi state, dl 2, rcx
time, r8 owner pointer, r9 action). The registration request uses zero
initial delegation and skips jail. Owners and signers share 18-byte
prefixes within their respective sets and have a big-endian u16 suffix.
Profile and runtime field names follow the earlier lifecycle and
RE-010-node115-validator-registration-rows packets. The active payload
holds two distinct u64 words per owner so shifted rows are detectable.
The divergences in map lengths, stale rows, nonzero active payloads with
absent delegation totals and the 1,001-profile case are synthetic
discriminators. They make no claim about reachable chain state.

The inferred map header is (high-bit sentinel, root, height, count).
Offsets below are relative to a node and hex except the decimal strides.
Parent pointers, parent indices, node occupancy, sorted unique key order
and complete row counts are checked before and after the call.

| State offset | Value stride | Values | Keys | Parent | Parent index | Length | Edges |
| --- | ---: | --- | --- | --- | --- | --- | --- |
| Active +10 | 16 | 0 | b8 | b0 | 194 | 196 | 198 |
| Profile +d0 | 88 | 8 | 3d0 | 0 | 4ac | 4ae | 4b0 |
| Time +288 | 28 | e4 | 8 | 0 | 218 | 21a | 220 |

A first fixture placed the active parent at +0 and the values at +8.
The split then read 0x1ac outside the mapped heap at 0x3518d2e. The
actual active insert stores the value at +0 (0x3518c8c), loads its
parent at +b0 (0x3518cc5), then tests parent length at +196. The
incorrect fixture read the value 22 as a parent pointer. The active
lookup at 0x3ccaa5b..0x3ccaadf independently uses +196, +b8 and +198.
The time lookup reads +21a at 0x3c3eece, starts keys at +8, and descends
at +220 (0x3c3ef53). Its insert uses +e4 for values at 0x3708754. The
profile iterator 0x37c8560 uses +4ac/+4ae/+4b0. The tree shapes come
from the earlier reward distribution packet's split routine.

### Observations

* At 0x3c3d5d3 the bytes `4881bee8000000e7030000` compare state +e8
  (profile count) with 999. `0f865b020000` at 0x3c3d5de takes the
  unsigned below-or-equal branch. Otherwise the return tag is 0x96.
  All five at/over-cap registrations took 52 interpreter steps each,
  without calling the protected-key selector, even for a duplicate or
  commission 10,001.
* Below the cap, 0x3c3d85f enters 0x3c3a700 before 0x3c3d911 calls
  active insertion at 0x4225b80. With 999 profiles and 1,000 active
  entries, a duplicate active key gives 0x97. With 999 profiles but 998
  active entries, re-registering the last profile replaces it successfully.
  Commission 10,000 passes and 10,001 gives 0x132. IP collisions with
  both the last key and a root separator return 0x133.
* Inserting before 143 keys creates three additional nodes per tree.
  The low-key insert at 999 creates two nodes per tree, reaching 1,000
  entries. The high-key insert at 999 creates no new nodes. The actor's
  active pair is zero, the profile carries the new action fields, and
  the time row contains now, the epoch and a cleared flag. The stale
  runtime case follows 0x3c3ef96 to 0x3f1a500.
* Unregistering the first, root separator (143), or final key at 1,000
  removes one entry from each tree and records the corresponding signer,
  owner and last history round (9) in retirement state. Calls at 0x3c3df4e,
  0x3c3e28c, 0x3c3e5a4 and 0x3c3e77b select the active, profile, runtime
  and retirement steps. A missing profile gives 0x95. A nonzero
  delegation total takes precedence (0x144), even for a missing key.

## Implementation and comparison

All 15 register and 6 unregister cases match the status and logical
changes from `register_validator_live` and `unregister_live`. The
interpreter compares all three ordered maps, unaffected row payloads,
the totals ring, the actor's meaningful fields, and the jailed and retired
key outputs. The Rust replay compares the complete lifecycle and
delegation objects to the expected delta read from each row. Structural
node counts, selector calls and instruction steps remain target-only
observations. Success, refusal and removal are inferred from post-state
independently of the returned tag.

All five single-byte controls completed and changed the expected status.
The offline log includes original and substituted operands and both tags.
Three separate Rust variants failed the intended assertions for permitting
registration at 1,000, retaining active stake after unregister, and
initializing the second registration clock to now. Both unmodified test
runs passed. No aligned byte comparison, normalization mask, or progress
gate is requested.

## Results and limitations

The interpreter retains the lifecycle packet's allocator, deallocator,
copy, compare and protected-key contracts. The selector returns an empty
set. These runs exclude real chain selection, the outer permission and
balance checks, change-profile, ring/tree migration, allocation failure
and unwind. The physical shape of Rust's BTreeMap, pointed-to string
allocations, relocation identity and all-caller closure are unmeasured.
No captured node, network, signing or chain action ran. Issue #3928
remains open. Next compare removal at 32 to 31 entries, where the three
trees can demote to rings in a single call.

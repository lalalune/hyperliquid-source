# RE-001 · #3914 · Resolve the vault pair writer in the shared L1 helper

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base `c46f43fc0e5afb0a7209083e0039c82aabd73194`.
Component `l1-shared`. This is a bounded compiler comparison and two operand
placements. No registry edit or progress gate is requested.

## Question and prior work

Which Rust writer belongs at the outstanding call from `0x38d2f2c`?
The [vault derivation packet](../RE-005-node115-vault-address-derivation/README.md)
already traced the pair and supplied the frozen corpus. The
[original caller](../RE-010-node115-l1-shared-hash-byte-matches/harness/src/bin/keccak_pair.rs)
used stand-in types. The [placement packet](../RE-010-i3914-l1-shared-relocations-wave1/comparison.json)
left offsets 61 and 264 open. The [inventory](../RE-001-i3914-l1-shared-denominator/inventory.tsv)
lists the callee as packet-proved-uncompared. At this base PROGRESS lists
552 first-party windows and 772,282 bytes. Checking the inline registry and all
911 shards one at a time found no overlap with this writer. The seed list is empty.

## Reproduce

From the checkout root on Linux x86-64, with the pinned Rust 1.95.0 toolchain,
Python 3 with Capstone 5, GNU sha256sum and system libjemalloc.so installed,
run the following. Use fresh replay-a and replay-b directories for clean links.

```sh
p=research/work-items/RE-001-node115-i3914-pair-a
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/check.py"
bash "$p/replay.sh"
```

The first Python command rechecks the saved candidate without building.
A replay from a second checkout produced identical compiler bytes and
relocation tuples with different terminal Rust symbol hashes. For fresh
objects only, the JSON comparison numbers legacy Rust symbols in first-use
order and replaces their final 16 hex digits with that number. This checks
the symbol stems and which references name the same instance. It preserves
all recorded names, code bytes, field offsets, kinds and addends.
The replay uses locked vendored paths, offline Cargo, one job, edition 2021,
release opt-level 3, overflow checks, ThinLTO, default codegen units and linker,
`-Csave-temps -Cllvm-args=--import-instr-limit=100`. The MIT probe uses the local vendor paths
from the [token-pair experiment](../RE-001-i3914-l1-shared-rebuild-token-pair/harness/Cargo.toml)
for rmp-serde 1.3.0, rmp 0.8.14, serde 1.0.229 and tikv-jemallocator 0.6.0.
Their original licenses apply. The local jemalloc override avoids rebuilding C dependencies. It produces an unprefixed sdallocx reference.
The exact tool versions, inputs and outcomes are in [validation.log](validation.log).
All build products stay under `work/i3914-pair-a`. Only the newly authored Rust
test runs. The node is read as data. No network or chain interaction.
To regenerate the records, pass `--objects work/i3914-pair-a/replay-a/release/deps --write`
to check.py. The coordinator owns repository-wide checks and PR review.
I checked local history and refs for overlapping work. The offline run could
not check live PR counts and did not submit a PR.

## Evidence

Change types: non-ui

Test results: [Offline log](validation.log) and [comparison](records.json) cover both builds,
the target, nine focused FDEs, each call operand and corruption controls.

Proof of change: The compiler emitted one write_named STT_FUNC whose relocation
names the derived CreateVault serializer. Searching all of .text with its actual
relocation fields excluded gives one matching address, independently of the
caller displacement. The caller's original Rust relocations identify the two
pending symbols. Its registered 517-byte source is read unchanged and hashed.
The checker places the two fields in memory using the writer match and the
unique memcpy GLOB_DAT slot. It then compares all 517 bytes.

Runtime logs: [validation.log](validation.log) records static checks and synthetic
fixture tests. [target.asm](target.asm) gives the complete three decoded bodies
with instruction bytes. [records.json](records.json) includes the unmodified
object body, symbol, ELF relocations, FDE records, hashes and raw differences.

### Observations

All intervals are linked ELF VAs, end exclusive. Subtract 0x1000 for .text
file offsets. The verifier decodes the selected .eh_frame records with their
CIEs and checks local branch boundaries. At `0x46dba10..0x46dbb9f`, the
caller copies 20 bytes to rsp+16, clears the tag at rsp+40 and passes rsp+16
at `0x46dbaf6`. The shared helper calls the writer at `0x38d2f2c`.
The writer sets 0x1000400, requests two elements, passes the original
pointer to `0x41d3a50` and the pointer plus 24 to `0x46c9450`.
Its exception section agrees at `0x331f9c` for 31 LSDA bytes plus one zero
alignment byte. The two bounded caller edges are checked by decoding entire
FDEs. No exhaustive indirect caller claim is made.

| Body | Raw equal | Outside relocation fields | After placement |
| --- | ---: | ---: | ---: |
| New writer 0x41d4c70..0x41d4eae | 535/574 | 534/534 | 574/574 |
| Existing partially placed caller 0x38d2ef0..0x38d30f5 | 510/517 | 509/509 | 517/517 |

All fields are four bytes, addend −4. For the writer, PLT32 offsets 67 and 187
reach array length 0x3d50270, 136 the creator element 0x41d3a50, 258 uint
0x3d517e0, 333 request 0x46c9450, 353 tuple end 0x41d3f60 and 570 unwind
PLT 0x63f0a50 (JUMP_SLOT 0x64ee178). GOTPCREL offsets 304, 516 and 562
use RELATIVE slot 0x64df4a0 → 0x635de30. These are target-observed bindings.
For the caller, PLT32 +61 encodes `3f1d9000` for the writer. GOTPCREL +264
encodes `0cc5c002` for memcpy slot 0x64df508. No other bytes are masked.

## Implementation and comparison

[Probe](probe/src/main.rs) models a creator as a 20-byte newtype serialized
as lowercase prefixed hex, followed by a named request map. These roles
are inferred from the prior vault evidence and registered children.
The additional tuple and vector instantiations influence inlining.
[mismatches.json](mismatches.json) preserves the original sources, complete
bodies and relocations for the three-tuple Vec writer (638 bytes) and
to_vec_named variant (759 bytes), both at import limit 65. Neither was
aligned or credited. They used the same manifest and release command with
the recorded main.rs in place of the final probe and the limit set to 65.

The tests compare the option-cleared pair to the 135 existing synthetic
fixtures, including integer and string width transitions. They check 126
complete byte sequences and nine length plus SHA-256 cases. Compact mode
and retaining a supplied fee are negative controls. The verifier flips each
unmasked byte separately, changes each masked target field and shifts every
destination by one. It also rejects dropped relocations, truncation and a
wrong addend for each body. These 1,073 controls include 12 operand changes
that still pass the relocation-only comparison.

## Results and limitations

One new dependency monomorphization, zero raw-equal, one relocation-qualified,
zero unmatched in the final writer comparison. The caller gains seven placed
bytes on a prior candidate. Its first twelve bindings are inherited. No new
first-party extent is counted. Original types and build flags remain inferred.
Child bodies, allocator equivalence, loaded imports, complete unwind metadata,
data and whole-node identity remain open. The next question is whether the
buffered path's 626-byte write_uint at 0x3d517e0 can be reproduced in this
serializer context. Neither a call binding nor the fixture tests prove that body.

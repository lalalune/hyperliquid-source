# RE-009 #3923 · AgentTracker at ABCI root slot 3

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 8faabd0d99. Can one five-map receiver explain both the root
descriptor and the cleanup paths of the decoded state images?

## Observations

[Slot 3](../RE-008-abci-hash-slots-115/README.md) at +0x3af0 and
[the field inventory](../RE-008-fam-a-order-decoders/state-fields/fields.tsv)
identify the 360-byte AgentTracker. The LEA at 0x5442414 in 0x54423c0
selects 0x64a81d8, with drop 0x56368c0, size 360, alignment 8, visitor
0x3d25960 and constructor 0x3d25900. Each caller below takes the address
of the field twice. [census.json](census.json) records those instructions,
ELF FDEs, full raw hashes, operand bytes, helper comparisons and frames.
Addresses are ELF VAs with exclusive ends.

| Drop range | Caller at +0x1fd0 | Caller at +0x4660 | Caller at +0x3af0 | Raw / 1259 |
|---|---|---|---|---|
|0x4875f20..0x487640b|0x4854da0| | |1091|
|0x4df69e0..0x4df6ecb|0x4de94a0| | |1093|
|0x56368c0..0x5636dab|0x5634bf0|0x563e6b0|0x5642360|1123|
|0x5a4e120..0x5a4e60b|0x5a48ab0|0x5a52a00|0x5a57e10|1125|

The [sequence reader](../RE-010-node115-agent-tracker-sequence-form/README.md)
supplies field names. At offsets 0, 72, 144, 216 and 288 the destructor
releases hash tables and bucket arrays with strides 64, 56, 48, 64 and
56 bytes. Zero masks skip the table release. The two overflow branches
per map use hashbrown 0.15.2 raw/mod.rs at 2489:9 and 169:43, bound by
source suffix and coordinates. Build and target path prefixes differ.
Zero capacities skip deallocation. Map 1 drops names inside 56-byte
extra-agent rows. Map 3 releases buffers in units of eight bytes.
Map 4 calls 0x5246b60 at bucket +8 once per live row and repeats for
remaining rows during unwind. The tree frees 368- and 464-byte nodes.

## Inference and comparison

[agents.rs](agents.rs) uses the [pending reader](../../../src/node115-nonce-key-decode/sequence/pending.rs)
model of a sorted set of address and time pairs per user. The tree
shape supports that model. Destruction alone cannot recover key ordering
or distinguish all possible 32-byte elements. Replacing the set by one
pair as in the older state decoder gives only 1182 bytes. Changing the
nonce width to 32 bits keeps 1259 bytes and fails comparison. An ordinary
nested Vec probe produced 1275 bytes with a reloaded inner pointer.
The independent Extras destructor keeps the allocation pointer across
slice destruction and releases the empty buffer. This is a layout probe,
with no claim about the original source spelling.

Two builds agree. The one STT_FUNC matches nine complete same-size FDEs
outside relocation fields. Only the four in this lane are registered as
rust-core dependencies under ABCI. Together 4432/5036 bytes match raw
and 4348/4348 outside 172 four-byte RELA operands. Each body has its
own placement. PC32 covers Locations, PLT32 direct calls and GOTPCREL
indirect references, all with addend -4. Filling the observed bindings
reproduces all bytes. This uses measured destinations. It does not
predict linker placement. Each one-bit mutation fails placed equality.
Only mutations in those fields survive masking, including all seven
cleanup target swaps per copy.

Each build also matches all seven cleanup FDEs per copy, their nested
call bindings and unwind records. The root descriptor agrees on its raw
layout and pointer slots. Both methods match including unwind, with
228/251 and 81/89 bytes raw. Five child descriptors agree on size,
alignment and pointer occupancy. These dependencies and methods already
have windows and get no additional credit. The tree helper has the same
849-byte extent but differs at 14 non-relocation positions near +67
and +500. The 11-byte group boundary differs from the 847-byte
0x41ad070. Child methods, transitive placement, runtime behavior and
whole-component identity remain open. No gate change. Next check which
tree iterator instantiation explains those two instruction orderings.

## Reproduce

From repository root on Linux x86-64 with Python 3.12, pyelftools,
Capstone and the cached locked crates from the Wave 21 hb_small harness.
Rust 1.95.0, edition 2024, opt-level 3, overflow checks, PIE, eight
codegen units, ThinLTO, inline threshold 450. The verifier builds
offline and reads post-LTO objects. The unused probe link permits
unresolved external calls. No linked probe or captured code runs.

```sh
d=research/work-items/RE-009-abci-agent-drop
rustfmt +1.95.0 --edition 2024 --check "$d/agents.rs"
taskset -c 0-3 python3 -Bu "$d/verify.py" >work/replay83.log
cmp "$d/offline.log" work/replay83.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_register_census_delta tests.test_state_rmp_result_115 tests.test_abci_vtable_census_115
objdump -d -Mintel --start-address=0x56368c0 --stop-address=0x5636dab artifacts/node/115/hl-node
```

Use --write to regenerate the body and comparison. From a baseline
without these four windows run `bash "$d/register.sh"`, stage the packet
and run `make catalogue`, then `make verify catalogue-check`.

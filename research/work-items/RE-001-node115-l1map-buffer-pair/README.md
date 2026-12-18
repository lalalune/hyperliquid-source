# RE-001 #3906 · Which buffers does the 208-byte row constructor destroy?

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 48af202e8d. Scope is L1Map::from_unique_rows at 0x4db5530.
No gate change.

## Observations

The .text FDE [0x4db5530,0x4db572d) occupies file offsets
[0x4db4530,0x4db472d). The replay verifies E8 calls at 0x596ff53,
0x59a5166 and 0x59b3e14 in FDEs beginning at 0x596fd00, 0x59a4f60
and 0x59b3c20. Caller enumeration is partial.

Adjacent qwords separated by 0xd0 compare equal on the duplicate path at
0x4db5580. At 0x4db5590..0x4db55a6 the result becomes 0x8000000000000001.
The cleanup loop uses a cursor at row+104, advancing 208 bytes. It loads
a capacity at +56, frees +64 with a size scaled by eight, then checks +96
against 0x8000000000000000 and zero before freeing +104 with size scaled
by 32. Both calls through RBX (0x4db55df and 0x4db55f9) use the slot
loaded at 0x4db55b3. The small path shrinks through 0x5805660. Above 64
rows the constructor calls 0x5156500. The short sort uses unsigned JAE
at 0x53e766c and JB at 0x53e76b2. See [offline.log](offline.log) for
the operand bytes, ELF slot addends, unwind bytes and raw comparisons.

## Implementation and comparison

[rows.rs](rows.rs) reuses the signed-rows constructor from
RE-001-node115-alt-l1map-bulk, the map from RE-001-node115-alt-l1map-insert
and the V200 layout model from RE-002-node115-sysroot-residual-census
(harnesses/rsc5_dequemap_d/lib/src/lib.rs). The unsigned 64-bit key,
Vec of eight-byte items and optional Vec of 32-byte items are inferred
from these operations. The other storage fields and all domain types
are unconfirmed.

Two fresh rustc 1.95.0 ThinLTO builds yield identical object section
bytes and comparison records. 470/509 bytes agree raw, 465/465 agree
outside 11 four-byte GOTPCREL and PLT32 operands. Every addend must
be -4, every object field zero, every decoded destination as recorded.
The checks include the FDE and CIE instruction streams allowing trailing
zero padding, personality slot, resume PLT stub and 44 equal LSDA bytes.
Truncation, extension and flipping a bit at each byte position fail.
Changing only the optional buffer element size to 16 changes only byte
+198 at 0x4db55f6, from shift count 5 to 4.

0x4db6580 qualifies with its own fields but fails the same-destination
test. Its tree builder, long-sort slot and deque cleanup are 0x5159040,
0x64e8450 and 0x4dee670. No credit for that copy. Nine distinct helper
comparisons (2,047/2,180 raw, 2,024/2,024 outside 39 fields) include
the insertion sort, tree, shrink and vector drop. The latter's instances
at 0x4dec3e0, 0x51b6650 and 0x5b12130 count once. No helper registration.

## Comparison with the registered copy

At c6f0aa41fc the #11355 entry for 0x4db5530 reuses 0x3cb3360.
The independent build gives the same constructor body hash and field
positions. This packet checks the calls that the copy analysis marked
as different. The table lists operand offsets from the constructor
start and the raw comparison for each destination in this build.

| Offset | Earlier callee | Callee at 0x4db5530 | Raw bytes |
| --- | --- | --- | --- |
| +0xff | 0x3881260 | 0x5156500 | 343/376 |

The [cross-check](../RE-001-node115-l1map-address-nonce/differing.py)
decodes these direct calls in both bodies and requires the local
relocation symbol to name the compared helper. It uses the offsets
from `differing_fields` in
[the copy evidence](../RE-001-node115-exact-copy-registration/differing.json).
Other pairs with different addresses can have equivalent referents.
No new coverage is claimed.

## Reproduce

From the repository root on x86-64 Linux with Python 3.12.3, Capstone
5.0.7, pyelftools 0.33, rustc 1.95.0 and LLVM 22.1.2:

```sh
p=research/work-items/RE-001-node115-l1map-buffer-pair
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py"
python3 -B research/work-items/RE-001-node115-l1map-address-nonce/differing.py
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

The log includes the exact commands for 16 codegen units, overflow checks,
opt-level 3 and the composite-rows allocator driver. Direct rustc, no Cargo
graph. Only the independently compiled Rust tests execute, including
layout, optional storage, extrema, duplicates and lengths 0, 1, 2, 20,
21, 64 and 65. [census.json](census.json) gives the complete source
and target hashes. Regenerate the comparison with census.py --write.

## Limits

Five helper extents still disagree (source/target). 0x5963650 is 252/233,
0x59d4d00 is 176/171, 0x4cbe740 is 2169/2153, and 0x3700f50 and 0x36e5d30
are 232/252. Indirect call internals, remaining data and vtables, original
types, placement and whole-ELF identity remain open. Next compare the
tree builder's 0x4cbe740 bulk insertion under different inlining contexts.

# RE-004 #3913 · Which record encloses the fee state at 0x30673b0?

Fees, node #115 Linux x86-64, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses with exclusive ends. Based on the
[unassigned outer caller](../RE-001-node115-l1-ownership/nested/) and
[earlier record comparison](../RE-004-fees-user-record/) at 4c6e781608.

## Observations

The only indexed direct caller of 0x329f6a0 is 0x31375b0, site 0x3137a59.
The body reads five fields. It reaches 0x30673b0 directly at 0x32a03a5 and
through 0x451a350 at 0x329f8d4. The only call of 0x451a350 is 0x451a3f7
to 0x30673b0. This checks the earlier option inference in a typed build.
The map exits reference m, l, r, T and F at 0x7931d5, 0x7932e9,
0x793504, 0x793e68 and 0x793f98. The inner reader has s, b, r and t.
Date has a similar pair of edges via 0x4519680 and directly to 0x2f68710.

The [paired model](../RE-004-fees-user-pair/row.rs) with 16 codegen units
reproduces the 8,347-byte outer body previously retained as an unequal
control for the 8,991-byte reader at 0x19bdf20. The two readers differ in
extent, calls and code. The original negative comparison still holds.
The compiled option, map and error paths support an outer fee UserState
with optional User, optional UserFeeState, user map, optional Date and
token map. Field ownership here describes monomorphized payloads. The
source type names and economic interpretation remain uncertain.

## Placed code

Only 0x329f6a0..0x32a173b is registered, as a vendored rmp-serde
dependency. Its FDE at 0x11da8e8 agrees with both post-LTO STT_FUNC
extents. Raw equality is 7,885/8,347. The 54 PC32, 40 PLT32 and 24
GOTPCREL fields place exactly with S+A-P. No other bytes change.
census.py tests target-derived bindings, repeated symbols, direct
destinations, dynamic slots, CIE and FDE instructions, personality,
unwind PLT and the 168-byte LSDA at 0x2a89fc. The 627 entries at 0x712da8
use bases +0, +900, +972, +1872, +2052, +2124, +2304 and +2484.
The indexed same-size scan found one matching body outside the fields.

The same builds place 15 helpers, including the two map readers
0x3144080 and 0x31c4390. Their placements, branches, unwind and raw
bytes are under helpers in census.json. In aggregate these give
16,209/17,177 raw equal bytes, 251 placed references, 1,520 more jump
entries and four more LSDAs. Each jump resolves to a decoded instruction.
No helper adds coverage. In particular 0x30673b0 uses exactly the object
bytes [already counted at 0x1a75ac0](../RE-004-fees-user-state-rmp/).
57 of its 77 destinations change. Comparing all of them keeps the paths
distinct without counting this implementation twice.

Expected tables 0x6474a58 and 0x6474eb8 point via +24 to 0x3c4cf30 and
0x3c4d170. Their 25-byte formatters use “field identifier” and “struct
UserState”. An explicit Serde expectation corrects the model's original
“struct FeeUserState” diagnostic. The Display adapter at 0x46dd7f0 uses
0x64df720. Error strings and decode.rs source suffixes, lines and columns
agree. Location prefixes and lengths differ. No data identity is claimed.

## Replay

Use the pair packet's locked offline dependencies and Rust 1.95.0.
Run from the project root

```sh
set -eo pipefail
p=research/work-items/RE-004-fees-user-outer
bash research/work-items/RE-004-fees-user-pair/build.sh
bash "$p/build.sh" | diff -u "$p/build.log" -
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

build.log includes the compiler, model digest, symbol sizes and the
four Rust record tests. census.py --write produces bodies.bin and
census.json. The default replay recomputes both from two builds and
checks the frozen files. offline.log records 204,192 rejected one-bit
changes, 369 shifted bindings, 32 shifted extents, 53 data or unwind
changes and 28 moved dynamic entries.

## Limits

Eight direct callees still differ in this build. The byte-sequence
path at 0x32a0a09 reaches 0x2f92520, 1,843 vs 1,979 bytes. The cleanup at
0x3029240 measures 172 vs 397. The two map drops at 0x392d0b0 and
0x392cb90 measure 845 and 849 vs 139 each. 0x3032870 and 0x30034a0
measure 39 vs 155. The 56- and 66-byte drops at 0x30273d0 and 0x3002010
differ outside relocation fields. Existing placements in other contexts
are separate evidence. No extra parent, helper or twin registrations,
transitive closure, whole-image equivalence or acceptance change.

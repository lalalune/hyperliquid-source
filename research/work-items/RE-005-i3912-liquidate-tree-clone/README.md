# RE-005 #3912 · LiquidateAction and the nested tree clone at 0x5227830

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The action-wire question is what the tree arm in the payload clone calls.
One complete Rust alloc dependency FDE is attributed to foundation. No gate change.

## Evidence

ELF virtual addresses. The [RE-010 traits packet](../RE-010-i3912-action-traits-clone-debug/)
identifies 0x5b55710..0x5b55830 as LiquidateAction::clone. A nonempty tree
(+0x18) and non-null root (+8) lead to the height load at 0x5b5578c and
`e8 98 20 6d ff` at 0x5b55793. The destination is the FDE
[0x5227830, 0x5227daa). Zero height branches to 0x5227ac5. Otherwise
0x5227858 loads a child at +0x1f0 and 0x5227868 recurses with height
minus one. Allocation requests 0x250 bytes. The node length is a u16
at +0x1ee. A 20-byte copy from +0x110 and the tree fields from +8
are consistent with eleven 24-byte values followed by eleven keys.
The calls at 0x5227944 and 0x5227b66 reach 0x522b500, which uses
4-byte elements at +8 and child pointers starting at +0x38.

[clone17.rs](clone17.rs) models the tree arm as an address to asset set
map, following the types in the traits harness. The widths and clone
behavior constrain this interpretation. They do not recover type names
or prove the meaning of each asset. The ring representation, request
enum and outer fields provide compilation context. The resulting parent
has a call to the selected compiler symbol at offset 131 but is 291
bytes versus 288. No parent or duplicate helper credit.

## Reproduce

From repository root, base 53e331988e with the RE-005-i3912-settlement-iterator
packet and this packet. Linux x86-64, rustc 1.95.0 (59807616e),
GNU binutils 2.42, Python 3.12.3 and pyelftools 0.33. The liquidate-rmp
control supplies the locked allocator dependency. Use fresh output
directories or reuse its existing control build. No binary execution.

```sh
d=research/work-items/RE-005-i3912-liquidate-tree-clone
sha256sum artifacts/node/115/hl-node
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-005-i3912-liquidate-rmp/liquidate.py work/stable9-control --build --control
bash "$d/build.sh" work/stable9-control work/dupe17-a
bash "$d/build.sh" work/stable9-control work/dupe17-b
bash "$d/build.sh" work/stable9-control work/dupe17-control 8
python3 -B "$d/census.py" work/dupe17-{a,b,control} >work/replay17.log
diff -u "$d/offline.log" work/replay17.log
objdump -d -Mintel --start-address=0x5227830 --stop-address=0x5227daa artifacts/node/115/hl-node
```

Append `--write` for evidence regeneration or `--register` for the
rust-alloc shard using register_census_delta, followed by make catalogue.

## Implementation and comparison

Two three-unit ThinLTO builds agree on the complete function section,
object hash and relocation records. The eight-unit control emits 1,337
bytes. The [unplaced object excerpt](bodies.bin) agrees on 1,262/1,402
raw bytes and all 1,254 fixed bytes. One relocation-qualified function,
zero full raw matches. [census.json](census.json) retains both hashes,
all raw differences and the 37 four-byte PC32, PLT32 or GOTPCREL fields
with addend -4. The replay checks each target destination independently
of byte masking. Both one-byte extent changes, two fixed-byte changes
and a bit flip in every operand are rejected. [offline.log](offline.log)
includes the 16 equal CFI rows and all 124 raw LSDA bytes including
19 call sites. No whole unwind-section comparison.

The nested clone matches at 0x522b500 (672/772 raw, 672/672 fixed).
The panic, unwrap, allocation error and panic-in-cleanup helpers also
match outside relocations. Assertion strings and panic locations include
the referenced source paths. The allocator slots resolve to 0x6355830
and 0x635de30. The resume PLT entry resolves to _Unwind_Resume.
The allocator implementations and transitive operands remain open.
There is no virtual dispatch in the selected body.

Cleanup remains unresolved. One compiler drop symbol (730 bytes) maps
to two 139-byte targets at 0x51af530 and 0x524e320. The other cleanup
at 0x5246570 is 901 bytes against 206. No linked identity claim.

For comparison, the verifier also reads unplaced compiler excerpts
from RE-002-node115-hashbrown-collections-drop-link and
RE-002-node115-hashbrown-residual-folds-link. It checks the unlinked
digests, all fixed bytes, target hashes and displacement destinations.
The two short drops have identical 139-byte compiler excerpts and both
call dying_next at 0x51e83d0. The folds packet has the same 901-byte
compiler section at offsets 4,140 and 81,528 (the linked offset 21,743
does not index that compiler archive). All 877 fixed bytes match.
These separate builds support the cleanup code shapes. Their type
arguments may be layout stand-ins. No additional windows are claimed.
Next try separating the drop glue from the alloc iterator in the same
build to reproduce the three cleanup bodies beside the clone.

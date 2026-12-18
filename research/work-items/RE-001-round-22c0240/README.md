# RE-001 #3914 · Both key sets used by 0x28a9b70

L1-shared, rust-alloc dependency. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 8294511e1f with the [20-byte collector](../RE-001-round-22bc500/)
and the independent MIT probe here. Can both collections in the same
quorum check come from one pair of L1Map fields?

## Observations

All coordinates are ELF VAs. In the [quorum FDE](../RE-008-node115-vote-quorum-variants/)
[0x28a9b70,0x28a9da1) the call at 0x28a9c4b reaches
[0x22c0240,0x22c06a3). The call at 0x28a9d46 reaches
[0x22bc500,0x22bc999). The first set goes to 0x36c7f70. The
second rule goes through 0x64e0160.

The first collector checks tag 2 at 0x22c0289, advances a range
by 32 bytes at 0x22c02c9 and reads the key in two 16-byte pieces.
It gets tree items through 0x238dfe0. The initial capacity has a
floor of four, with byte counts scaled by shifting left five.
At 0x22c050c the layout arguments are alignment 1 and size 32.
The second collector passes alignment 1 and size 20 at 0x22bc824.
The replay checks these instructions and both calls to 0x231e050.
Both collectors bypass sorting for one item. The 32-byte path uses
0x26d28e0 through length 20 and slot 0x64e4e18 for longer inputs.
It allocates a 368-byte leaf and calls 0x1cec4a0.

## Inference and comparison

The probe replaces the previously opaque 32-byte ballot prefix with
L1Map<Digest, ()> and retains L1Map<Address, ()> in the second word
group. Each projection clones the keys into a BTreeSet. The two newtypes
model arrays of 32 and 20 bytes. The names, type identities, enclosing
tracker and specific quorum rules remain inferred. The 230-byte
digest_keys and 816-byte clear_votes expose the specializations for
comparison. Neither is claimed as the quorum caller.

Both opt-level 3 ThinLTO builds retain the two sorts on upstream types,
the local vote-action sort and the u64 vector reserve. Removing the
vote-action sort changes the collector lengths to 1,117 and 1,171.
The compiler conditions establish a reproducible build for these
windows. Recovery of the original crate graph is still open.

| Target | Probe | Raw equal | Equal outside fields | Fields |
|---|---|---:|---:|---:|
| 0x22c0240 | 0x586c0 | 1077/1123 | 1071/1071 | 13 |
| 0x22bc500 | 0x58b30 | 1130/1177 | 1125/1125 | 13 |
| 0x26d28e0 | 0x717e0 | 253/257 | 253/253 | 1 |
| 0x1cdcdb0 | 0x47120 | 2028/2121 | 2021/2021 | 25 |
| 0x26c8910 | 0x71a10 | 234/238 | 234/234 | 1 |
| 0x3df8160 | 0x40a50 | 1639/1683 | 1639/1639 | 11 |
| 0x14f2f50 | 0x410f0 | 1719/1763 | 1719/1719 | 11 |

Seven of 16 selected FDE pairs qualify outside the 75 four-byte
PC32, GOTPCREL and PLT32 fields. None is raw equal. census.json
records unmodified bytes, hashes, both frames and every operand.
The checker resolves instructions against .rela.text and the two
images including imported symbols, relative pointers, assertion
messages and Locations. Frame programs after resolving addresses
and the three LSDA call-site payloads (40, 35 and 45 bytes) agree.
Each replay rejects 8,465 byte, target and boundary mutations per link
and separately checks every single field omission.

## Reproduce

From the project root on Linux x86-64 with cached locked dependencies,
rustc 1.95.0, Python 3.12, pyelftools 0.33, Capstone 5.0.7 and GNU
binutils 2.42 run

```sh
D=research/work-items/RE-001-round-22c0240
(cd "$D" && sha256sum -c MANIFEST.sha256)
alloc=$(bash research/work-items/RE-001-agent-expiry-3be8660/build.sh)
tmp=$(bash "$D/build.sh" "$alloc")
python3 -B "$D/census.py" "$tmp" >"$tmp/replay"
cmp "$tmp/replay" "$D/offline.log"
objdump -d -Mintel --start-address=0x22c0240 --stop-address=0x22c06a3 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x28a9b70 --stop-address=0x28a9da1 artifacts/node/115/hl-node
readelf -Wr "$tmp/first/probe"
```

build.sh uses five final codegen units, overflow checks, profiling
jemalloc and --emit-relocs. No captured or linked ELF runs. To regenerate
use --write on the census command before `python3 -B "$D/register.py"`
and `make catalogue`.

## Limits

Only 0x22c0240 is newly registered. No first-party credit or gate
change. offline.log gives all nine differing extents. Two five-byte
tail jumps reach 513- and 502-byte iterator bodies, short of the
target's 545 and 534. Growth and finish_grow still differ. The 32-byte
builder grows to 2,215 bytes from 1,755. Both driftsort_main wrappers
and both quicksort bodies differ, although the intervening drift::sort
functions now qualify. The checker follows the two direct edges through
those wrappers and rechecks separate earlier placements of all nine
targets. Whole-link helper, data, vtable and unwind identity remains
open. Next isolate the 0x1cba850 call in the 32-byte builder to test
whether outlining the split operation recovers its extent.

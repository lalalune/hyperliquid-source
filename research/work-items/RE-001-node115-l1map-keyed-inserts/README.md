# RE-001 #3906 · Keyed L1Map insertions

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference bdff2bb1966fdfc520f3a32ed22fa8d27dd4b1ef. Can a single
entry implementation account for replacement and absent-key returns at
these three base Location references? Static comparison only. No gate change.

## Evidence

ELF VAs, exclusive ends from .eh_frame within .text. The five E8 sites are
decoded from their respective caller FDE starts. These are bounded xrefs.

| Range | Call sites | Raw equality | Equal outside 14 fields |
|---|---|---:|---:|
| 0x4dd1ce0–0x4dd2231 | 0x5a718be | 1312/1361 | 1305/1305 |
| 0x4dd26f0–0x4dd2c99 | 0x537b342, 0x537c152 | 1400/1449 | 1393/1393 |
| 0x4dd37f0–0x4dd3d0c | 0x50a5985, 0x50a5ba5 | 1259/1308 | 1252/1252 |

* At 0x4dd1fab–0x4dd1fd9 a hit wraps the index, uses stride 48 and
  adds 24. At 0x4dd2110 the previous 24 bytes go to the output at +8
  before the replacement is stored. The leading word is 1 on this path
  and 0 on insertion. The caller is in RE-008-i3926-heartbeat-maps-5a71730.
* At 0x4dd2abb the comparison length is 32. The ring has stride 104 and
  value offset 32 (0x4dd29fd–0x4dd2a05). At 0x4dd2b2a the old 72 bytes
  are copied out before all 72 bytes are overwritten. This resolves the
  duplicate-key question in RE-008-digest-quorum-vote-item-115 for this
  specific collection call. No inference about vote acceptance follows.
* At 0x4dd3acd the stride is 40 and the offset is 24. At 0x4dd3c10 the
  previous word and byte return in RAX and DL. A miss returns DL=2 at
  0x4dd3ca1. See RE-010-node115-user-entry-handlers for the two callers.
* Each tree below 32 rows demotes before lookup. Ring misses at 64 or
  more promote. See the length checks at 0x4dd1d13 and 0x4dd1e78,
  0x4dd2723 and 0x4dd2898, 0x4dd3822 and 0x4dd3983. Each bounds failure
  uses 0x9171a2 and 0x649cc08, resolving to "Out of bounds access" and
  base/src/l1_map/entry.rs line 64 column 17. The memcmp slot is 0x64dfb50.

## Implementation and comparison

rows.rs instantiates the MIT modules from RE-001-node115-foundation-l1map-insert-inlined
with byte arrays and three words, nine words or a word and bool. These are
layout witnesses. Original domain types and the build graph remain unknown.
Each layout gets its own rustc 1.95.0 ThinLTO build with 16 codegen units,
optimization level 3 and overflow checks. The compile-only allocator adapter
is from RE-001-node115-l1map-composite-rows. No Cargo dependencies.
The alternate VacantEntry implementation from the insert-calls packet gives
1362, 1460 and 1302 bytes respectively, all rejected.

Two clean builds agree per layout. The three registered inserts give
3971/4118 raw and 3950/3950 outside 42 fields. census.json preserves
the individual object relocations, target destinations, source symbols,
body hashes, CIEs, FDEs and exception tables. Only the four-byte PC32,
PLT32 and GOTPCREL operands with addend -4 are excluded from byte equality.
Each target operand must resolve to its listed destination. CFI comparisons
account for link addresses and trailing alignment. All three LSDAs match
for 36 bytes each. Short, long and one-bit mutations at every byte,
including relocated fields, fail. The nine Rust tests exercise both
thresholds, replacement and wrapped rings in the reconstruction only.

Thirty distinct helper comparisons give 29007/30380 raw and 28900/28900
outside 370 fields. They include the three bulk pushes at 0x4cf3630,
0x4cb11a0 and 0x4cd8520 and recursive insertions at 0x4c67b80, 0x4c724c0
and 0x4c5fdb0. No helper or twin is registered here. The dying_next
comparisons remain open in these builds. At 0x51dcf80 only 140/938
raw bytes agree. At 0x51dfbc0 and 0x51e8020 the objects have 958 bytes
against 938 each. Deeper reserve, growth and sort paths, external routines,
allocator identity, global relocation placement, caller closure and whole
ELF identity remain open. No vtable dispatch was identified in the three
inserts. Next check whether retaining the owning tree iterator as a separate
drop site changes dying_next without disturbing the parent.

## Reproduce

Run from the repository root on Linux x86-64. Python, Capstone, pyelftools,
compiler versions, source hashes, exact compiler flags and operand bytes are
in [offline.log](offline.log). Only the Rust test harness executes.

```sh
p=research/work-items/RE-001-node115-l1map-keyed-inserts
python3 -B "$p/census.py"
python3 -B "$p/register.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

To regenerate the evidence use census.py --write first, then register.py
--write and make catalogue. The registrar routes just the three inserts to
fp-foundation. No execution of captured artifacts is required.

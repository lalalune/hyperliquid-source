# RE-006 #3915 · Map and scalar fields of Book

Orderbook, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 3e9acc25d9. Static only. No gate change.

## Question and observations

Can the two market specializations be told apart without using the
relocated calls in their field writers? These are the 16 in-lane field
functions from [the original build](../RE-006-node115-orderbook-fde-wave3/).
All addresses are ELF VAs in hex. offline.log gives exclusive ends, the
three destinations per function in RELA order and per-body counts.

| Field | Output | Bytes each | First group | Second group |
|---|---|---:|---|---|
| user_states | owned | 412 | 2458a90, 2459390 | 391a240, 3919ea0 |
| user_states | borrowed | 286 | 24588e0, 2459ca0 | 391b540, 391a120 |
| last_trade_px | owned | 258 | 2458740 | 3918b30 |
| last_trade_px | borrowed | 145 | 2459530 | 391b4a0 |
| total_sz | owned | 243 | 2458370 | 3918c40 |
| total_sz | borrowed | 145 | 2458020 | 3919290 |

Pairs list perpetual first. The scalar writers are shared across the two
markets within each group. The two 145-byte fields have the same code
apart from their references, so the object lookup requires the actual
key bytes. It checks the symbols for write_str, write_uint, collect_map
and reserve in both builds.

## Placement

* At 2c6bee0 and 3c13960 use spot_books or perp_dexs to identify the
  Books paths. +25b and +ef in each Books routine call the owned and
  borrowed Book writers. Each has three calls after asset. Use the
  parent writer's asset and reserve calls to bind the owned scalar
  and growth helpers. Use the borrowed writer's key and asset calls
  for the string and unsigned integer helpers.
* Starting with the parent's asset string, require the eight consecutive
  pointer and length pairs from halfs to total_sz. This gives the tables
  at 642f918 and 646e898. The last word points to 459570 in both groups.
  The other two selected strings are local to their group.
* Follow each market's [reader](../RE-006-book-user-state-194c500/)
  through +2f9, +135 and +257 to a 509-byte map collector. Its +fe
  destination selects a single 346-byte collector calling it at +a7.
  Follow incoming calls at +e2 in a 368-byte converter and +e9 in a
  636-byte pair writer. Exactly one 831-byte FDE calls that pair at
  +17b and +215. Exactly one 1,581-byte FDE calls the converter at
  +395 and the same pair at +263. These give the two collect_map
  targets. This search uses no field writer operand. In particular
  it does not require the reverse inference from writer to converter.
  See the four map lines in offline.log for all intermediate VAs.

## Reproduce

At repository root, Linux x86-64, rustc 1.95.0 (59807616e), Python 3.12,
Capstone and pyelftools. Use fresh output directories. build.sh compiles
the earlier locked MIT harness twice offline using separate Cargo homes,
release ThinLTO, overflow checks and saved objects with four jobs.
Only the ELF objects are inspected. Neither executable runs.

~~~sh
p=research/work-items/RE-006-book-fields-391a120
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh"
python3 -B "$p/fields.py" >work/i89/fields.log
cmp "$p/offline.log" work/i89/fields.log
~~~

Use fields.py --write --register to reproduce placed.bin, comparison.json
and the existing updater's four dozen operand placements. Follow with
make catalogue and make verify catalogue-check.

## Limits

Apply S - 4 - P to 40 PLT32 and eight PC32 fields. The rebuilding
objects agree with each other and the original hashes in previous.json.
4,212 bytes agree before and 4,374 of 4,374 after. All 16 complete FDEs
match after placement without masks. One mutation per byte, 32 wrong
lengths and all other same-sized placements fail. No new extents. The
inferred market names rely on matching reader and writer specializations.
No claim of independent linker layout, helper or data identity, unwind
matching or an integrated application build. Next check the larger Book
writers' SideMap and order slab calls.

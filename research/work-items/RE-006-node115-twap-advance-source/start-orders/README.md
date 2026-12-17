# RE-006 i3915 — from TWAP event through heap push into order storage

Orderbook Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on 3338b4a56430fe41e1c69dbda3af0b537ffb5511.

## Reproduce at repository root

```bash
set -e
p=research/work-items/RE-006-node115-twap-advance-source/start-orders
w=work/i3915orders
bash "$p/run.sh" "$w"
for f in "$p"/*.hex "$p"/{trace.log,windows.json}; do cmp "$f" "$w/${f##*/}"; done
sha256sum --quiet -c "$p/MANIFEST.sha256"
```

Use the exact work path for compiler location strings. Python assertions
enabled, GNU binutils and rustc 1.95.0 -O edition 2021, overflow checks,
16 units as in start-heap. Each layout built twice with identical rlibs.
Static target reads only. Independent MIT Rust from start-heap and
RE-006-node115-twap-finish-source/entry-rust with a typed payload.
No new dependencies.

## Evidence

Change types: non-ui

Proof of change: both previous insert providers wrote only the total.
Now the start PLT32 fields at +609 reference the actual defined Rust
tree::insert in the same archive. The calls at VA 0x5a10ad0 and
0x5a10d70 reach 0x4dd1790 and 0x4dd7800 respectively. The caller lends
the 104-byte order, copied on entry. The two-state byte at +34 leaves
2 for a vacant return as observed at insert +0x4d2. Params restricts
that lane to bool, an inferred layout. Tests use 1 in place of the
previous arbitrary 5. Due retains its nonzero packed date. Passing by
value with a separate raw due representation produced 797 caller bytes,
borrowing with that representation produced 703. Using Due throughout
restored all 661 positions after placement.

Runtime logs: trace.log has full FDE disassemblies, relocation records
and input hashes. tests.log includes both expected mutant failures.
Test results: 15 tracker tests, five tests per layout including the
previous detail and calendar cases. Each new sequence starts 64 IDs in
descending order, replaces 32 in the full ring, inserts unsigned maximum,
then replaces 32 again. All 67 queue keys drain in due order and 65
distinct IDs remain. Tests check stored time, user, flags lane, duration,
zero fills and initial counter. Test providers resolve one fixed user.
Production comparison leaves lookup and resolution as external hooks.

At insert +0x1a9 the nonzero search tag and unsigned length >=64
jointly permit promotion. Both compiler predicates match the same 21
bytes at +0x1a6. The skip branches bypass the respective builder calls.
One-bit changes at each predicate position fail equality. Changing the
actual Rust threshold to 65 fails both promotion tests.

## Comparison and remaining work

Controller records in windows.json and unplaced hex strengthen start-heap.
Both complete starts remain 626/661 raw and 661/661 with the ten recorded
relocations. The shared alloc push remains 438/446 and 446/446 with two.
No masks or additional coverage. The two inserts span 0x4dd1790..0x4dd1ce0
and 0x4dd7800..0x4dd7d50. Compiler output is 1354 vs 1360 bytes with
731 and 730 raw equal positions respectively, no normalization or
registration. The default Rust deallocator takes alignment 8 where
the target sized release takes flags zero. Frame and branch offsets
also differ. Writer, outer user map, unwind and linked equivalence
remain open. No gate. Next resolve the two user-entry resolver bodies
at 0x4da6d70 and 0x4da7360 before replacing the test lookup path.

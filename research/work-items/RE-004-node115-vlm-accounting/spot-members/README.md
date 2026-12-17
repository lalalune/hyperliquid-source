# RE-004 #3913 fees | Shared token index through member lookup

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 81d47b659f170afca2aadb0e66931802894a8ec2. Independent MIT changes in
src/node115-fees/src/{spot_members,spot_index,lib}.rs and tests/spot_members.rs.

## Evidence

Change types: non-ui

Proof of change: spot-exclusion still needed an external member callback.
MemberBooks::value now uses the suppression index again for the selected
pair token and resolves the ordered group from a second physical table.
For amount 199 the reversed group gives price 26 and quotient 51. The
other order fails first stored-word acceptance and local zero gives missing.

Observed ELF VAs in offline.log include complete FDE disassembly. At
0x3bf6406 the route tail-transfers via slot 0x64e4e90 to 0x3c11570
(RELA in spot-books). The token index at +88 has the same base as the
earlier suppression lookup. The +16 value of its 24-byte row becomes
the +152 key for the +232 table. Each table bypasses hashing for one row.
0x3c11659 and 0x3c116f0 call 0x47172c0 with separate seeds. 0x3ed2280
uses high seven bits and a 16-lane control mask. Its multiply by five
then shift left five selects 160-byte rows at 0x3ed22f9. The existing
probe now returns the selected row to avoid repeating the search.

The first paired helper 0x3c4a9b0 calls 0x469f430 with offsets 0 and
32 into that row, reading +24 in each (spot-books and current disassembly).
The second 0x3c059f0 confirms +24 and +56, then selects singleton lists at
344-byte stride. These offsets imply ordered token IDs. The Rust reader
assumes coherent immutable lists and reverse maps, folding repeated probes.

Runtime logs: offline.log records tool versions, hashes, raw bytes, seed,
mode, Rust hashes and quote followed by expected hashes and quote. Run at
repository root with assertions enabled

```sh
p=research/work-items/RE-004-node115-vlm-accounting
for d in spot-index spot-exclusion spot-members; do
  python3 "$p/$d/replay.py" >/tmp/"$d".log && cmp /tmp/"$d".log "$p/$d/offline.log"
  (cd "$p/$d" && sha256sum -c MANIFEST.sha256)
done
cargo test -q --offline --locked --manifest-path src/node115-fees/Cargo.toml
python3 -m unittest tests.test_fees_vlm_accounting_115 tests.test_fee_solvency_and_vlm_gates_115
```

Test results: tests.log has 60 Rust and five Python passes. Initial test
diagnostic required Debug on SpotQuote and was removed. Prior spot-index
replay changed only its current source hash (previously
2e1d5827e3c6da66440eca02de82e982f3258647d8e9fdc5ac5c85bdda8b9880).
All 448 prior matches, 256 negative controls and the entire spot-exclusion
log reproduced. Current debug and release each match 320 fixtures. Modes
0/1 swap order (32/32 different), 2/3 hide rows, 4/5 corrupt indices,
6 excludes before a corrupt group, 7 uses singletons, 8 suppresses before
a corrupt group and 9 supplies a non-singleton. Missing is -2. Invalid
candidate -3 models the bound failure without reproducing panic handling.

Static interpretation covers the direct route and exclusion through group
selection, then separately the second helper through list selection given
first-helper success. The hash uses RE-014 instruction interpretation.
Probe masks are modeled, with decoy row zero and mirrored controls. Final
pricing uses RE-011 spot-paired-price vectors and floor conversion at zero
decimals. These are composed projections. No native execution, full helper
trace, compiled match, mask, registration or gate claim. Next resolve
first-level deque selection at 0x469f493 and its ordinary book counterpart.

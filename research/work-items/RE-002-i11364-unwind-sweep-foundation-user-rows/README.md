# RE-001 #3906 and RE-002 #11364 | Which book owns each user map?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and offline compiler objects only. No reader or captured
executable ran.

The [earlier pair](../RE-001-node115-l1map-hinted-user-rows/) used one
compiler symbol for both visitors. The two functions have identical fixed
bytes. Their callers distinguish the markets, and the current build emits a
separate matching Rust instance for each. This adds two unwind records.
Code coverage and the Foundation gate stay unchanged.

## Evidence from the caller

| Observed ELF address | Spot | Perp |
| --- | --- | --- |
| Book reader | 0x4ad3210 | 0x49c4280 |
| Byte visitor at Book +0xef3 | 0x47ffe40 | 0x4800900 |
| Error formatter | 0x4d9c150 | 0x53d59d0 |
| Map or sequence dispatch | 0x48e7150 | 0x4944230 |
| Map visitor | 0x5970100 | 0x597dba0 |
| Sequence visitor | 0x59beb30 | 0x59948c0 |
| State decoder | 0x4a20980 | 0x4c02160 |
| Conversion | 0x58c25f0 | 0x58c2440 |
| Row constructor | 0x4dbba70 | 0x4db3300 |
| Drop row | 0x5b0b170 | 0x5b0b0a0 |
| Drop value | 0x5957df0 | 0x5957d20 |
| Drop vector | 0x59494a0 | 0x59493f0 |

[RE-006](../RE-006-book-cloid-4800900/) identified the shorter book byte
visitors. The Spot visitor loads 0x649b5d8 at +0x4f0. The other calls
0x5380020 at +0x4de, whose +0x20 loads 0x64a5f60. The pointers at table
offset 24 resolve to the two 25-byte formatters. They pass the 17-byte literals
`tuple struct Spot` and `tuple struct Perp` at ELF virtual
addresses 0x7d3a0d and 0x7a02c8 respectively to the output writer.

Both Book +0x6a3 and +0x23e0 call the same dispatch within each column.
The calls at dispatch +0x135 and +0x1e3 select map and sequence. The
sequence path reads a tuple, then calls an 84-byte wrapper. Its calls at
+0x12 and +0x44 match the map's direct calls at +0x17f and +0x19d.
This also distinguishes the [conversion pair](../RE-010-i3924-book-user-state-from/)
whose order was previously inferred from addresses. Both paths reach the
same constructor and the same three destructors within each market.
[paths.json](paths.json) records 47 direct call sites across the paths.
The market names are inferred from the diagnostic and this call graph.

## Ownership on unwind

The compiler's state and key types are layout models. The successful row
has a 20-byte key and an 88-byte value starting at +24. Both visitors
advance by 112. A failed key read, value read or conversion enters the
vector cleanup at +0x565. Failure in vector growth instead enters +0x552,
drops the pending value and joins vector cleanup at +0x568. A panic in the
normal row destructor enters +0x57a to continue dropping remaining rows.
The three calls during cleanup use action 1 with distinct landing pads.

[build.sh](build.sh) compiles both market types from the existing harness.
Features md, fg, c2, d1, d2 and d3 retain the conversion and whole-row
drops. Each control adds one standalone state reader and a vector of those
states. With v3 only the Perp visitor changes. With v4 only Spot changes.
The affected visitor adds 24 to the row pointer at +0x4e4 and calls the
value destructor in both loops. The adjustment, increment and shorter NOP
change nine fixed bytes without changing the extent or unwind record.
This explains why equal unwind data alone cannot distinguish these builds.

## Scope and replay

Rust 1.95.0 builds the user library with eight codegen units and the driver
with sixteen, ThinLTO, optimization level 3 and overflow checks. The
[compiler records](records.json) retain all six bodies, relocation types,
addends, symbol labels and unwind records. The replay looks up callee sizes
by the full object symbol before omitting LLVM-private numeric suffixes.
Twenty RELA fields per selected visitor use the previous address bindings.
The two complete placed bodies match 2,942 bytes with no masks. The shared
unwind decoder resolves pointer fields and compares ranges, CIEs, personality,
CFI including padding, LSDAs and type entries. Neither control receives credit.

Helper closure remains open. In the joint build the called state reader is
7,809 bytes against 7,583, conversion is 450 against 431, row drop is 174
against 204 and value drop is 112 against 202. Equal lengths for vector drop
and construction do not imply equal helper bodies. No helper, data or
whole-ELF credit is claimed.

From the repository root with locked crates cached, run

```sh
p=research/work-items/RE-002-i11364-unwind-sweep-foundation-user-rows
bash "$p/build.sh"
python3 -B "$p/replay.py"
python3 -B -m unittest -v tests/test_foundation_user_row_frames_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Offline log](offline.log) includes the builds, targeted tests and repository
verification. Changes cover this packet, the focused test, README and
generated progress outputs.

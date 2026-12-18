# RE-001 #3906 · Mempool address map constructor

Foundation, Linux x86-64 node #115. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 9a8b13e0d1. Static comparison only.

## Observations

The [mempool reader packet](../RE-001-node115-mempool-map-27cb670/)
identified the 48-byte rows and recorded a negative 874/543-byte
constructor comparison. The .eh_frame FDE at 0x11a2e18 spans
[0x2daa670,0x2daa88f) in ELF VAs. [mempool.py](mempool.py) checks
the following calls into this extent.

| Visitor | Call |
|---|---|
| 0x2790480 | 0x27906ba |
| 0x27cb670 | 0x27cb8b6 |
| 0x27d8150 | 0x27d8318 |
| 0x2810790 | 0x281093f |
| 0x281c6f0 | 0x281c89b |

Below two entries the branch at 0x2daa69a skips sorting. From two
through twenty the insertion sort call at 0x2daa7f6 supplies a sorted
prefix of one. At 21 and above 0x2daa80b calls through 0x64e8510.
The loop at 0x2daa6b0 compares 16 + 4 key bytes in adjacent rows.
Equal keys produce tag 0x8000000000000001. The cleanup loop at
0x2daa700 and its unwind counterpart at 0x2daa850 each advance
48 bytes and call 0x2303430. That helper reads the vector at +24,
then calls 0x23001a0 from data +16 in steps of 352. On the unique
path the comparison at 0x2daa71a retains a deque through 64 rows
and selects the tree above it.

## Reconstruction and controls

[rows.rs](rows.rs) models the address and pending transactions with
the existing MIT EVM decoder types. These are layout hypotheses. The
additional transaction, vector, deque and map cleanup roots retain the
nested destructors. The [SmallMap probe](../RE-001-node115-text-builders-2dacee0/build.sh)
uses an adjacent array window to test sorted keys.

Two clean builds with LLVM inlining threshold 205 produced the same
543-byte constructor. 490 positions agree raw and 487/487 agree outside
14 four-byte fields. [offline.log](offline.log) records the signed
displacements, addends and symbols. [census.json](census.json) retains
the target and source hashes, all raw differences, destinations,
CFI and 60 LSDA bytes. Every field must resolve to the expected slot
or target. Both one-byte shifts and a one-bit change at each of 543
positions fail. Only this extent qualifies among the four equal lengths
in [0x2d98000,0x2daf000).

| Callee | Role | Threshold 205 / target bytes |
|---|---|---:|
| 0x2303430 | row destructor | 195/195 |
| 0x23a64e0 | tree collection | 397/397 |
| 0x24d7fa0 | deque shrink | 376/376 |
| 0x26c8ef0 | insertion sort | 304/304 |
| 0x36f2410 | stable sort via 0x64e8510 | 283/321 |
| 0x2de8910 | vector cleanup | 192/192 |
| 0x2dec430 | deque cleanup | 94/94 |

The six equal lengths also qualify outside relocation fields with
operand checks. The default inliner emits a 481-byte constructor and
recovers the 321-byte stable sort from the same Rust symbol. This
explains the direct helper edges across two profiles. No helper or
twin credit. The original compiler settings, deeper calls, dynamic
resolution, transaction schema and whole-component identity remain open.

## Reproduce

From the repository root on Linux x86-64 with the locked dependencies
available offline. Rust 1.95.0, opt-level 3, overflow checks, ten rlib
units, four link units and ThinLTO. Neither linked probe nor node runs.

```sh
h=research/work-items/RE-001-node115-mempool-builder-2daa670
bash "$h/check.sh" >work/mempool-builder-replay.log
cmp "$h/offline.log" work/mempool-builder-replay.log
(cd "$h" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
objdump -d -Mintel --start-address=0x2daa670 --stop-address=0x2daa88f artifacts/node/115/hl-node
```

# RE-001 #3906 · Mempool JSON object cleanup

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline bf7b68e049. Static analysis only.
Does the map arm of address_to_txs pass each whole row or its value
to cleanup when JSON deserialization fails?

## Observations

One .text FDE spans 0x2790480–0x279083b, exclusive end. The Mempool
reader 0x1e848c0 reaches dispatcher 0x2d83c40 at 0x1e84c64 and
0x1e84d4f. Its calls at 0x2d83e75 and 0x2d83d31 enter this map visitor
and the earlier [array visitor](../RE-001-node115-mempool-map-27cb670/).
The map reads the key through 0x298d9b0 at 0x2790559 and the vector
through 0x1e2a580 at 0x27905ff. The duplicate key text is at 0x5f7454.

| Operation | Map call site | Array call site | Destination |
|---|---|---|---|
| Growth | 0x2790672 | 0x28108b5 | 0x64e65e8 → 0x43bc3d0 |
| Construction | 0x27906ba | 0x281093f | 0x2daa670 |
| Drop row | 0x279072d | 0x28108ed | 0x2303430 |
| Error | 0x2790777 | 0x2810982 | 0x2e322d0 |
| Drop temporary | 0x27907be | 0x281099d | 0x277a460 |
| Drop vector | 0x27907d5 | 0x28109fb | 0x277b0b0 |
| Drop row on unwind | 0x27907fc | 0x28109bc | 0x2303430 |

At 0x279070f the visitor increments r15. At 0x2790726 it forms the next
row pointer 48 bytes beyond rdi. The two 195-byte drops at 0x2303430
and 0x277a460 each call 0x23001a0 twice and stride by 352 bytes.
Their compiled bodies have the same hash.

## Interpretation and controls

The [existing Rust model](../RE-001-node115-mempool-map-27cb670/src/lib.rs)
uses an Address and a vector of (Time, TransactionSigned) pairs. With
ten codegen units the loop passes the row base. With six units the same
955-byte extent contains an extra add rdi,24 at offset 655 and passes
the value field. Six unmasked bytes differ. This distinguishes the
cleanup paths without identifying the original build partition.

The [replay](census.py) checks two builds across all ten map_rows objects.
870/955 bytes agree raw and 867/867 agree outside 22 four-byte PC32,
PLT32 and GOTPCREL fields with addend -4. It verifies destinations,
relative GOT entries, resume PLT, CFI instructions and 76 LSDA bytes.
The read.rs panic location differs at line 597 vs 570, column 9.
No other equal-size FDE passes the layout mask. Swapping either drop
destination passes the mask and fails the full comparison. Truncation,
extension, a one-byte shift and all 7,640 single-bit changes fail.

## Reproduce

From repository root, Linux x86-64, rustc 1.95.0, Python 3.12.3,
pyelftools 0.33 and GNU binutils. Use fresh output directories.
The build uses the earlier locked probe offline. No binary execution.

```sh
set -eu
d=research/work-items/RE-001-foundation-mempool-object
bash "$d/build.sh" work/pool28 10
bash "$d/build.sh" work/pool28b 10 6
python3 -B "$d/census.py" work/pool28/o10 work/pool28b/o10 work/pool28b/o6 >work/pool-replay.log
cmp work/pool-replay.log "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2790480 --stop-address=0x279083b artifacts/node/115/hl-node
```

Use --write to regenerate census.json and bodies.bin. Register on the
base with `python3 -B "$d/register.py"` and `make catalogue`.

## Remaining gaps

The next-key and vector readers and all three direct drop helpers
qualify outside their own fields. The key reader is 181 vs 197 bytes,
peek_error 207 vs 102, builder 874 vs 543 and custom error 110 vs 123.
No additional credit for those helpers, twins or earlier visitors.
Key representation, transitive placements, unwind personality and
whole-program behavior remain open. No gate change.

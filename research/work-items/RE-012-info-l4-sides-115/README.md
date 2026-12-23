# RE-012 #3921 · Who releases both completed L4 snapshot sides on unwind?

Component `info-api`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs with exclusive ends. Source base d894d8519a.
One rust-core dependency window. No first-party bytes or gate change.
The [ownership inventory](../RE-001-node115-l1-ownership/members.tsv)
lists this address as open with an orderbook lead through 0x23dc4e0.
The info-api allocation follows the snapshot output type. It makes
no first-party ownership claim for the builders or their shared glue.

## Observations

Both snapshot builders pass book +0xa8, then book +0xc8 to the same
collector within each builder. The first result occupies stack +0x1b0
and the second stack +0xe0. After both returns they move the two
24-byte results to +0x90 and +0xa8. The exception tables distinguish a
partially initialized array from a complete one.

| Path | Collector and calls | Second call landing | Trigger call and landing | Array drop |
|---|---|---|---|---|
| Spot 0x23dc4e0 | 0x22ef790 at 0x23dc509, 0x23dc52b | 0x23dcd1d | 0x23dcbe4 → 0x23dcd53 | 0x23dcd68 |
| Perpetual 0x23dcd80 | 0x22ef4c0 at 0x23dcda9, 0x23dcdc8 | 0x23dd5f4 | 0x23dd49e → 0x23dd62a | 0x23dd63f |

On failure of the second collection, the first alone is released via
0x2314e30. On failure rendering a trigger the separate vector goes
through 0x243acd0 before RDI receives stack +0x90 and the pair goes
to 0x242aff0. The two calls in the last column exhaust direct E8
references in .text. No RELATIVE pointer targets the pair destructor.
The market names follow the calls to 0x23e02c0 and 0x23de9f0
in the [order renderers](../RE-012-info-order-slab-115/).

At 0x242b013 a zero first length skips directly to the capacity
test. Each live element calls 0x230af10 on payload +24, advancing
200 bytes at a time. Nonzero capacity releases capacity × 200 bytes
with flags zero even for zero length. The second vector starts at
+24 and uses the same rules. Its nonempty allocation is released
by a tail jump at 0x242b0b2. On a row exception the two pads at
0x242b0cc and 0x242b0c7 converge at 0x242b0dc. The index already
includes the throwing row. The last row therefore skips further row
destruction at 0x242b103. The comparison at 0x242b137 distinguishes
a throw during the first vector from a throw in the second. Only the
first case calls the second vector destructor at 0x242b143. A second
throw from 0x242b10c or 0x242b143 reaches panic cleanup at 0x242b156
or 0x242b150 respectively.

## Reconstruction and controls

[rows.rs](rows.rs) takes the array drop function for two vectors of
20-byte addresses paired with the MIT [row](../RE-006-i3915-perp-rows/row.rs)
and optional priority. The array, tuple and field names are sufficient
Rust projections. Other layouts with equivalent destruction remain
possible. The earlier [layout study](../RE-002-i3929-rust-core-drop-layouts/)
identified the two loops in generator/fold.txt. Here the actual recursive
row, vector and array drop glue are compiled together with the locked
allocator. Three codegen units emit a 654-byte array destructor. Two
give the following results in both builds.

| FDE extent | Raw equal | Fields | Placed | FDE address | LSDA address and size |
|---|---:|---:|---:|---|---|
| 0x242aff0..0x242b15c | 327/364 | 10 | 364 | 0x110981c | 0x21a2e4, 40 |
| 0x243acd0..0x243ad92 | 170/194 | 6 | 194 | 0x110c6fc | 0x21b3a8, 28 |
| 0x230af10..0x230b039 | 253/297 | 11 | 297 | 0x10f4098 | 0x20dcd0, 28 |

Only the first row is new. Both helpers have prior registrations.
[census.py](census.py) follows the sides symbol's PC32 reference and
checks that the vector and array refer to the same recursive row
symbol. The array matches one of 68 single-start FDEs of length 364
masking just four bytes per object relocation. PLT32 and GOTPCREL
place destination − 4 − field VA. The complete placed bodies agree,
with no residual masks. All 324 single-bit mutations outside fields
and all ten one-byte shifts of destinations fail. [census.json](census.json)
records both builds' common result, the rejected control, the raw
bodies, caller evidence and the placed CIE at 0x103d604, 104-byte
FDEs and exception tables. The free and panic slots, personality
and resume import are checked. These bodies contain no vtable calls.

## Reproduce

Run at the repository root on Linux x86-64 with the locked offline
dependencies, GNU ar, pyelftools and Capstone. Use fresh A and B
directories. [offline.log](offline.log) gives versions and hashes.
No captured code or probe entry point runs.

```sh
set -eu
p=research/work-items/RE-012-info-l4-sides-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
make fde-index
for d in work/i93/A work/i93/B; do
    bash "$p/build.sh" "$d" work/i93/deps
    python3 -B "$p/census.py" "$d"
done
for o in work/i93/A/{2,3}/rows.rows*.o; do
    cmp "$o" "work/i93/B/${o#work/i93/A/}"
done
```

No original build partition, global link or full component identity
is established. The allocator and panic implementations, indirect
callers and the builders themselves remain outside this comparison.
Next resolve the register allocation difference in the tree branch
of the side collectors at 0x22ef4c0 and 0x22ef790.

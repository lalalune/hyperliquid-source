# RE-001 #3906 · Hyperliquidity spot_to_range JSON sequence

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base cd48e6e269. Does the StrRead visitor reproduce the 40-byte
row cleanup inferred from the [MessagePack paths](../RE-001-node115-spot-range-27f36d0/)?

## Target observations

[range_json.py](range_json.py) checks ELF VAs and code references.
The label at 0x1eebf29 in 0x1eeb790 loads the contiguous bytes
`spot_to_rangeensure_order_bucket_guardstruct Hyperliquidity with 2 elements`.
Calls at 0x1eebb21 and 0x1eebc5c reach 0x2d88950. Its call at
0x2d88a41 enters **[0x2803960, 0x2803b73)**. The tuple call at
0x28039e3 reaches 0x1de8960, which calls 0x22a83b0 at 0x1de8b2a.
That reader loads `Range` at 0x22a849a and calls 0x1f88db0 at
0x22a84b8. The field table 0x6451008 resolves to `order_sz`
and `points` at 0x459b60 and 0x616ac7. Both compiled field
relocations and symbol extents are checked. The 0x1f88db0 reader
calls 0x1e29610 twice, once per representation.

The loop at 0x2803a60 adds 40. TEST at 0x2803a6d followed by
JLE skips the release when the capacity word is nonpositive.
For positive words SHL by three and LEA with a scale of two
compute 24 bytes per point at 0x2803a75. This agrees with a
zero capacity or absent vector skipping the free. Growth slot
0x64e6930 resolves to 0x43bbc60. The builder call at 0x2803ac6
reaches 0x2da7d40, shared with both binary arms. Duplicate keys
use the literal 0x5f7454 and custom error 0x2e322d0.

## Reconstruction and limits

[src/lib.rs](src/lib.rs) uses wave 5 SmallMap, RE-008 Spot and
quantity models, and an optional Range with a vector of Points.
Point types, transparent wrapper and additional tagged context are
build hypotheses. Eight codegen units yielded a 529-byte visitor.
At nine units two clean builds agree with [bodies.bin](bodies.bin).
One relocation-qualified body, zero raw-equal functions, 485/531
bytes raw-equal, 483/483 outside 12 four-byte PC32, PLT32 and
GOTPCREL fields, all with addend -4. [census.json](census.json)
records each displacement, hashes, raw differences, FDE, CFI
and 24 equal LSDA bytes. Both ±1 start shifts and changes to
the entry, stride, signed branch, shift and last call fail.
Each redirected field passes the masked comparison and fails
destination validation.

[offline.log](offline.log) records the helper comparisons separately.
The 849-byte tuple reader agrees outside all fields. Its tuple
table 0x64216d8 resolves at slot +24 to 0x26a13d0 and the expected
tuple length is two. The tuple's actual Entry relocation selects
a 363-byte reader against 394 bytes at 0x22a83b0. A separate
Option of Range root reproduces that target (370/370 outside
fields), and its relocation selects a matching 2381-byte Range
reader (2129/2129 outside fields). This independent path leaves
the Entry call unresolved. The builder is 594 vs 462 bytes,
peek_error is 207 vs 102 and error is 207 vs 71. Other transitively
called bodies, data, vtables, CIEs and final placement remain open.
Next test an unwrapped Option with this context to resolve the
Entry discrepancy. No helper credit, denominator or gate change.

## Reproduce

From the repository root with cached locked dependencies on Linux
x86-64. [check.sh](check.sh) builds twice with rustc 1.95.0,
ThinLTO, overflow checks and saved objects. Passing a directory
containing builds 1 and 2 replays them. Neither probe nor capture
is executed.

```sh
p=research/work-items/RE-001-node115-spot-range-json-2803960
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/check.sh" >work/spot-json-replay.log
cmp work/spot-json-replay.log "$p/offline.log"
```

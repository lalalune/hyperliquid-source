# RE-001 #3906 · ReferenceOracle ktm JSON object and tree cleanup

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference d4e978a370. Can a typed object visitor recover the same
nested cleanup as the ktm sequence, including its 845-byte tree drop?

## Evidence

ELF VAs, ends exclusive. ReferenceOracle at 0x1f053d0 references
`ktmutlrocstruct ReferenceOracle with 4 elements` at 0x1f05d05 and
0x1f06d25. The two calls at 0x1f059af and 0x1f05ad0 reach 0x2d79780.
Its object call at 0x2d799b5 reaches **0x27c4560..0x27c485e**.
The array at 0x27f7890 reached from 0x2d79871 uses tuple reader
0x1ddc950. The two paths share key reader 0x262c5c0 and converge at
tracker reader 0x1e9c640, through 0x1dbb3b0 on the object side.

At 0x27c4719 NEG followed by JO selects the tree drop at 0x27c4704
for the high-bit-only word. Zero skips the free. Otherwise 0x27c4724
scales by 16 then three, and 0x27c472e uses the free slot loaded at
0x27c46f4. The outer loop advances 72 bytes at 0x27c4709. The 44-byte
row drops at 0x277cc50 and 0x2306500 also occur in the array path.
The vector drop calls the latter at 0x277dccc. Exchanging either
operand passes a mask-only check and fails destination validation.

## Implementation and comparison

The [array probe](../RE-001-node115-oracle-trackers-27f7890/src/lib.rs)
instantiates SmallMap of ReferenceOracleKey and a transparent wrapper
over MedianStreamTracker of Px. The attribution to ktm follows the
parent, key, tracker and drop layout. The wrapper and compiler partition
are experimental. The [driver](build.sh) keeps visit_map out of line.
Two fresh builds per partition give identical map_rows objects.

| Complete .text FDE / STT_FUNC | Units | Raw equal | Outside fields | LSDA bytes | Differences outside fields with other partition |
|---|---:|---:|---:|---:|---:|
| 0x27c4560..0x27c485e | 5 | 692/766 | 690/690 | 64 | 574 |
| 0x2470ac0..0x2470e0d | 10 | 821/845 | 821/821 | 16 | 14 |

Only the visitor is registered. One relocation-qualified window, zero
raw-equal, zero unmatched in that selection. [census.json](census.json)
and [offline.log](offline.log) retain complete differences, hashes,
CFI instructions, LSDA and all 19 visitor and six tree fields. All are
four-byte PC32, GOTPCREL or PLT32 with addend -4. The verifier checks
destinations, slots, unwind PLT and literal data. Both shifts, length
changes and 12,888 individual bit flips fail across the two extents.

The five-unit tree differs at offsets 67..74 and 500..507 with one
equal byte in each span. The ten-unit CValidator to LatestValue of Px
tree matches outside fields. The validator object at 0x27bf213 calls
the same address. The only other bodies passing the mask are 0x3938130
and 0x52431f0. They differ at +0x33f in the location address, 0x646ebc0
and 0x64a36e8 versus 0x642fba8. All three locations agree on navigate.rs
line 600 column 48, including the path bytes. This typed comparison
supplements the [placed tree evidence](../RE-001-i3906-map-pair-48/).
No extra credit for helpers or twins.

## Reproduce

From the repository root, Linux x86-64 with rustc 1.95.0, Python 3.12.3,
pyelftools 0.33, binutils and cached locked dependencies. Fresh output
directories, optimized ThinLTO with overflow checks. Static only.

```sh
set -eu
d=research/work-items/RE-001-foundation-ktm-object
python3 -B research/work-items/RE-001-foundation-map-json/stage.py work/ktmrows
CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=5 RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' \
  cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
  --manifest-path work/ktmrows/Cargo.toml --target-dir work/ktmdeps
bash "$d/build.sh" work/ktm30 work/ktmdeps
python3 -B "$d/census.py" work/ktm30 >work/ktm-replay.log
cmp "$d/offline.log" work/ktm-replay.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x27c4560 --stop-address=0x27c485e artifacts/node/115/hl-node
```

The recorded run reused work/cross29/deps from the same stage and
locked build. Use --write on the census command for initial generation.
Register on the base with `python3 -B "$d/register.py"` and `make catalogue`.

## Limits

Key, has_next_key, growth, both row drops and vector drop qualify outside
their fields. The value helper measures 253 vs 189 bytes, builder 473
vs 478 and custom error 110 vs 123. No single partition here reproduces
both visitor and tree. Downstream calls, data, vtables, allocator,
personality, placement and full identity remain open. No gate change.
Next isolate the inlined branch in the 253-byte next_value_seed.

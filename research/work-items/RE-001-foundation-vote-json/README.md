# RE-001 #3906 · Validator vote JSON map and value cleanup

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 01977902f9. Can the two negative controls from the
[map arm](../RE-001-foundation-vote-map/) and
[record drop](../RE-001-foundation-vote-value/) explain this JSON path?

## Observations

All addresses are ELF VAs. At 0x1ee65e1 the reader at 0x1ee5cf0 names
ValidatorL1VoteTracker and the field at2. Its call at 0x1ee61ed reaches
0x2d60af0, whose call at 0x2d60d25 enters the JSON visitor. The loop
copies 304 bytes at 0x27abcb9. It calls 0x1db9350 to check for another
key, 0x2944ea0 to decode the enum and 0x1dbac10 for the value.
The store at 0x27abd1e and reload at 0x27abdb8 use rsp+240.
The builder call at 0x27abe31 targets 0x2dacaf0. The error branch
loads the 13 bytes at 0x5f7454 (`duplicate key`) and calls 0x2e322d0.

At 0x27abeb4 the value is at +176 and the next row at +304.
Both 0x27abec2 and the landing pad at 0x27abf6c call 0x230e990.
The MessagePack visitor calls it at 0x27c6a22 too. This destructor
tests a leading allocation, then distinguishes the tree case at +24
by overflow on negation. The ring case calls 0x24af0b0 twice for
40-byte elements, including when empty. On unwind 0x230ea95 drops
the second slice. The +72 field uses the same sentinel with a
32-byte stride and separate cleanup at 0x230e6b0. See [offline.log](offline.log)
for incoming bytes, object hashes and operand checks.

## Implementation and comparisons

| Full FDE, exclusive end | Allocation | Raw equal | Equal outside fields | Fields | LSDA bytes |
|---|---|---|---|---|---|
| 0x27abc30..0x27abfdd | foundation | 844/941 | 841/841 | 25 | 108 |
| 0x230e990..0x230eadc | foundation, rust-core | 285/332 | 280/280 | 13 | 52 |

The [visitor probe](../RE-001-node115-vote-tracker-map-28023d0/src/lib.rs)
uses the [state types](../RE-008-alt-state-type-decoders/harness/state/l/src/votes.rs)
and [SmallMap model](../RE-001-node115-foundation-smallmap-content-wave5/small_map/src/de.rs).
It keeps visit_map out of line. The earlier six-unit build missed 231
non-relocation bytes. Setting the final ThinLTO import instruction limit
to 80 recovers the JSON body and reproduces the registered MessagePack
body unchanged. The enum and value helpers qualify at 1,019/1,167 and
174/189 raw, respectively, with matching CFI and 64 and zero LSDA bytes.

The typed probe still emits 202 bytes for the value drop. Separately,
the five-unit [layout probe](../RE-001-foundation-vote-value/value.rs)
with limit 65 emits the same 332 bytes previously rejected for the
342-byte 0x1c5e710. This build uses node115-base L1Map with inert words
and representative field types. It supports the cleanup layout. Exact
payload types, key ordering and original compiler settings remain inferred.

The two runs use shared locked rlibs and separate output directories.
All six visitor objects, one state object and five layout objects agree.
[bodies.bin](bodies.bin) retains the unmodified functions in address order.
[census.json](census.json) gives FDE records, raw differences, symbols,
destinations and helper results. Both FDE instruction streams and LSDA
bytes agree. The only excluded bytes are four-byte PC32, PLT32 and
GOTPCREL fields with addend -4. The checker pins destinations, local
GOT resolutions and memcpy and _Unwind_Resume imports. Of the equal-length
FDEs only 0x27abc30 matches the visitor mask. The drop mask admits
0x5955560 too, but six operands differ, including the slice at 0x57dc550.
No peer or helper credit. Redirecting either the builder or the second
map cleanup survives masking and fails binding. All 10,184 single-bit
changes, one-byte shifts, extensions and truncations fail.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, binutils, rustc 1.95.0.
From the repository root with locked dependencies cached and fresh output
paths. Only static analysis and compilation, no probe or capture execution.

```sh
set -eu
d=research/work-items/RE-001-foundation-vote-json
p=research/work-items/RE-001-node115-vote-tracker-map-28023d0
CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=5 RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0' \
  taskset -c 0-4 cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
  --manifest-path "$p/Cargo.toml" --target-dir work/deps74
for i in a b; do taskset -c 0-4 bash "$d/build.sh" work/vote74$i work/deps74 6; done
python3 -B "$d/census.py" work/vote74a work/vote74b >work/compare74.log
cmp "$d/offline.log" work/compare74.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x27abc30 --stop-address=0x27abfdd artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x230e990 --stop-address=0x230eadc artifacts/node/115/hl-node
```

Append --write to the Python invocation to regenerate the census and bodies.
For initial registration run `python3 -B "$d/register.py"` and `make catalogue`.

## Remaining gaps

Zero raw-identical bodies. The visitor's builder is 1,024 vs 572 bytes.
Key cleanup at 0x23114c0 qualifies, but the section-local call to 0x2783150
has 694 vs 82 bytes. The layout build reproduces the slice and second map
cleanup. Its trees at 0x2478840 and 0x2474d20 are respectively 194 vs 206
and unequal outside fields at length 845. Recursive edges, CIE/personality,
allocator, full data and vtable closure and a single linked build remain
open. No gate change. Next test whether sharing the outcome-operation
destructor with another root keeps the local key cleanup out of line.

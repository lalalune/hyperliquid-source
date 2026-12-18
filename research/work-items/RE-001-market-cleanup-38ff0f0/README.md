# RE-001 #3906 · Cleanup of two market records

Foundation allocation, rust-core dependency. Static Linux x86-64 node #115,
artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline c519815c5f. Can the two complete parents of the shared tracker
cleanups be reproduced with the same slab layout and different map bindings?

## Replay

From the Linux checkout root with fresh build directories run

```sh
p=research/work-items/RE-001-market-cleanup-38ff0f0
bash "$p/build.sh" market-a
bash "$p/build.sh" market-b
rustc +1.95.0 -Vv
cargo +1.95.0 -V
c++filt --version | head -1
python3 -c 'import elftools,sys; print(sys.version.split()[0], elftools.__version__)'
sha256sum src/node115-base/src/l1_map.rs research/work-items/RE-001-node115-l1map-sampler/jem.rs research/work-items/RE-001-node115-fam-a-type-drop-glue/harness/Cargo.{toml,lock} src/node115-risk-spot-hold-reserve/vendor/hashbrown-0.15.2/src/raw/mod.rs
python3 -B "$p/census.py" work/market-a work/market-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

build.sh uses locked offline indexmap 2.7.1 and rustc 1.95.0 with four
codegen units, ThinLTO and overflow checks. Each clean build compiles
state.rs separately for First, Second and a wider Share. The linker is
true. Neither probe nor node runs. offline.log records the toolchain,
inputs and replay. The comparator adapts RE-001-tree-cleanup-3937f60
using ELF readers from RE-001-map-evm-state-378eb40. Add --write to
recreate bodies.bin and census.json. On an unregistered base use
`python3 -B "$p/register.py"` then `make catalogue`.

## Observations

Complete half-open ELF FDEs and post-ThinLTO STT_FUNC sections follow.
Each caller passes a stack address. The table pairs the four E8 sites
per instance in order of stack offsets 0x158, 0x288, 0x20 and 0x158.
census.json retains caller bounds, instructions, raw target bytes, field
destinations, helper comparisons and exception records.

| Instance | Range | Call sites | Raw | Outside fields |
|---|---|---|---:|---:|
| First | [0x38ff0f0,0x38ff3e8) | 0x389bbc1, 0x389ec5d, 0x38a0904, 0x38a47f6 | 648/760 | 644/644 |
| Second | [0x38eb770,0x38eba68) | 0x389e061, 0x389e39d, 0x38a7c34, 0x38aaa46 | 663/760 | 644/644 |

At +0x20 each loop walks two records starting at base+0xa8 and
base+0xc8. Two hash tables follow in destruction order at base+0 and
base+0x38. The second bucket walk advances 160 bytes per call to
0x3d823c0. At +0x145 the code loads the slab pointer from base+0x88.
Each 272-byte slot skips tag 2. Otherwise the first capacity at slot+80
scales by eight. At slot+120 both the high-bit-only sentinel and zero
skip the second release, which scales by 32. The two register-indirect
calls use r13 loaded from 0x64df4a0. The last map at base+0xe8 receives
a tail jump on success and a call on unwind.

| Relative instruction sites | First | Second |
|---|---|---|
| +0x31 and +0x2b2 | 0x38f0490 | 0x38eba70 |
| +0x1f0 and +0x2de | 0x38ee570 | 0x38ee690 |
| +0x2cf | 0x38eb630 | 0x38ecd30 |

## Comparison and controls

The two unplaced bodies coincide. Each comes from its own generic
instance and has independent symbol checks for the five differing calls
or jumps. Swapping those five destinations passes masked equality and
fails the operand check. The only exclusions are 29 disjoint four-byte
PC32, PLT32 and GOTPCREL object fields per body, all with addend -4.
The checker resolves the GOT, resume import and hashbrown 0.15.2 overflow
locations at raw/mod.rs 2489:9 and 169:43. The vendor path prefixes
differ and both are checked. Each 80-byte unwind record agrees on range,
augmentation length and CFI after excluding CIE distance and the two
relocated pointers. The two object relocations are checked and the
72-byte exception tables agree exactly.

Both builds must agree on all records. One flipped bit at each byte,
a one-byte shift and both length errors are rejected for each body.
Changing Share from 32 to 40 bytes produces a 764-byte First body.
An earlier rlib probe produced 739 bytes with a single signed test for
the second capacity. Direct binary-crate compilation preserves the
two branches here.

## Interpretation and limits

The slab model follows the layout evidence of
RE-006-i3915-orderbook-core-drops-and-lookup. The paired maps, user keys
and client ID tracker are hypotheses informed by the book.rs and exch.rs
models in RE-008-node115-vendored-p02-decoders. The two markers distinguish
call graphs. Cleanup alone leaves market identity, hasher choice, opaque
payloads and original type names unresolved.

The slab, two IndexMaps and bucket vector helpers agree outside their
relocations in these builds. Level map helpers are 742 versus 439 bytes
and the bucket helper is 350 versus 345. The checker separately replays
the stored comparisons and destinations from RE-008-alt-exchange-book-multi
and RE-010-alt-trading-state-json-decoders for those three addresses.
The two remaining user maps are 363 versus 284 bytes. Next isolate
their ring drops at 0x458e360 and 0x4591100 from their tree walks.

Two relocation-qualified roots, zero raw-identical and zero unmatched
in this selected pair. No helper or duplicate credit. Allocator, panic
and resume implementations, deeper helper bindings, helper unwind,
CIE and personality identity and linked placement remain open. No
virtual dispatch observed in these roots. No whole-ELF or gate claim.

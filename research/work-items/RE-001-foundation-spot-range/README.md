# RE-001 #3906 · Spot to optional Range

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference ba7c4626f7. Static comparison of two full map visitor FDEs.
Can the same Rust type account for the 40-byte rows on both paths?

## Evidence

All addresses are ELF VAs. The [foundation records](../RE-001-node115-foundation-owner-evidence/functions.tsv)
identify both duplicate-key readers. The [log](offline.log) records
the call displacements, literal xrefs, frames, object hashes and operand
bindings. [census.json](census.json) retains every raw mismatch offset,
source relocation and target destination. [bodies.bin](bodies.bin)
contains the unmodified compiled visitor sections in ascending VA order.

* The MessagePack caller at 0x1a5d780 refers twice to `spot_to_range`
  at 0x5c9b02 and calls 0x1923450 twice. Its call at 0x1923585 enters
  [0x27b7180, 0x27b7584). At 0x27b7199 the reservation is capped
  at 0x6666 rows (floor of 1 MiB / 40). Zero skips allocation.
  The four-byte argument to 0x17d0760 at 0x27b725e selects only
  `Spot` at 0x45a114. At 0x27b72f2 marker 0xc0 takes the absent branch,
  producing the high-bit-only capacity sentinel. Otherwise 0x27b7322
  calls 0x1bba6d0, which references `struct Range with 2 elements`.
* The JSON caller at 0x1eeb790 refers twice to the same field name
  at 0x5d318c and calls 0x2d88950 twice. Its call at 0x2d88b85 enters
  [0x27be710, 0x27bea10). At 0x27be83d the value reader 0x22a83b0
  handles null or calls 0x1f88db0 with `Range` and table 0x6451008.
  Both codecs reference `order_sz` and `points`.
* Both visitors reach 0x2da7d40 and use the 13 bytes at 0x5f7454
  for a duplicate-key error. The MessagePack loop at 0x27b74b0 advances
  by 40. A signed capacity at row +8 of zero or less skips the free,
  otherwise the allocation at +16 is freed with size 24 times capacity.
  Both unwind paths reach 0x2777c60.

## Implementation and comparison

The [Rust probe](src/lib.rs) models an L1Map with the project's
[SmallMap visitor](../RE-001-node115-foundation-smallmap-content-wave5/small_map/src/de.rs)
and Spot, size and price types from the [locked state harness](../RE-001-foundation-map-json/stage.py).
The optional Range model follows the [Range and Point reader](../RE-002-node115-serde-ack-range/typed.rs).
The field default and precise quantity semantics remain assumptions.
The probe also instantiates standalone Range and vector reads. Keeping
the visit_map boundary and compiling four codegen units reproduces the
signed cleanup test. Six units produce 1,055 and 790 bytes and fail
the complete extent check.

| Start | Codec | Raw equal | Equal outside fields | Four-byte fields | Equal LSDA bytes |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x27b7180 | MessagePack | 961/1028 | 960/960 | 17 | 24 |
| 0x27be710 | JSON | 698/768 | 696/696 | 18 | 40 |

Two fresh builds agree on all four post-ThinLTO probe objects.
Two of two visitors qualify outside PC32, PLT32 and GOTPCREL fields
with addend -4, zero are raw-identical. CFI instructions agree.
Each is unique among same-size target FDEs under its mask. The checker
also requires ordered destinations, GOT pointees, unwind PLT symbol,
duplicate and Spot strings and the short-read error record. A redirected
first operand passes the mask alone and fails the binding check. Shifting
by one, changing either length by one and all 14,368 single-bit flips fail.

Seven helper bodies also qualify outside relocation fields, with no
additional credit. They are the MessagePack key, Range and duplicate
error readers, JSON key availability check, vector growth, shared builder
and vector cleanup. The [previous Range comparison](../RE-002-node115-elf-rmp-message-readers/)
at 0x1bba6d0 reproduces with 5,308/5,640 raw bytes and equal CFI and
128 LSDA bytes. The builder has 420/462 raw and equal CFI and 44 LSDA
bytes. The checker classifies their operands and compares jump tables.
Recursive destination and vtable closure remains open.

Four JSON helper extents differ (source/target): 0x1dbe640 175/184,
0x22a83b0 374/394, 0x1d75420 207/102 and 0x2e322d0 110/123.
The read.rs panic location differs in path and line (597/570).
Allocator, panic handling, personality and final ELF layout remain
open. No identity gate change. Next isolate the JSON option seed
and compare the standalone Option<Range> instantiation to 0x22a83b0.

## Reproduce

From repository root on Linux x86-64 with cached locked dependencies,
Python 3.12.3, pyelftools 0.33, binutils and rustc 1.95.0. The Cargo
step supplies the dependency rlibs. Use fresh output directories.
Neither probe nor captured executable is run.

```sh
set -eu
d=research/work-items/RE-001-foundation-spot-range
python3 -B research/work-items/RE-001-foundation-map-json/stage.py work/rows15
CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=4 RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' \
  cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
  --manifest-path work/rows15/Cargo.toml --target-dir work/rows15a
for i in a b; do taskset -c 0-4 bash "$d/build.sh" work/ranges26$i work/rows15a 4; done
taskset -c 0-4 bash "$d/build.sh" work/ranges26neg work/rows15a 6
python3 -B "$d/census.py" work/ranges26a work/ranges26b work/ranges26neg >work/ranges-replay.log
cmp "$d/offline.log" work/ranges-replay.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x27b7180 --stop-address=0x27b7584 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x27be710 --stop-address=0x27bea10 artifacts/node/115/hl-node
```

Append --write to the census invocation to regenerate census.json and
bodies.bin. Register once with `python3 -B "$d/register.py"` before
`make catalogue`.

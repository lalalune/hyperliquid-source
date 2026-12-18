# RE-001 #3906 · JSON PerpDex annotation map

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline ba7c4626f7. Static analysis. Can the 699-byte JSON visitor
be reproduced with the same row type as the MessagePack visitor?

## Observations

All addresses are ELF VAs. [The paired trace](../RE-001-foundation-annotation-maps/census.py)
checks the parent calls in 0x1ee7330 to 0x2d5c5d0 and the corresponding
MessagePack path from 0x19fd1b0 through 0x1c28a60. The call at 0x2d5c805
enters the JSON FDE [0x27a3a60, 0x27a3d1b). The load at 0x27a1eb2 on
the other path supplies the four-byte key name Perp. Both visitors
use 120-byte rows, builder 0x2dae0d0 and destructor 0x230ac20.

At 0x27a3b81 the JSON visitor calls 0x1dbb230. Its call at 0x1dbb2c7
leads to 0x1f58e60. That reader references the same l, c, d, n, k
field names as 0x1917dc0. Its vtable reference at 0x1f5a06a selects
0x6426810. The method at +24 resolves to 0x27736d0, which loads
`struct Annotation`. On failure the JSON map cleanup calls 0x230ac20
at 0x27a3c33 on the value eight bytes into each row and advances
by 0x78 at 0x27a3c38. The duplicate branch loads `duplicate key` at
0x5f7454 and calls 0x2e322d0. [The log](offline.log) includes the
raw call encodings and field xrefs.

## Rust model and controls

[The probe](src/lib.rs) uses Perp and Annotation from the locked
[state model](../RE-001-foundation-map-json/stage.py) and the
[map visitor](../RE-001-node115-foundation-smallmap-content-wave5/small_map/src/de.rs).
The key wrapper and logical field types remain inferences. The earlier
[MessagePack probe](../RE-001-foundation-annotation-maps/) produced
JSON lengths 882 and 683. Building both map types together by including
the [spot range probe](../RE-001-foundation-spot-range/src/lib.rs)
and using five codegen units gives identical objects in two builds.
This is a probe partition choice. Original crate boundaries are unknown.
Six units produce JSON 743 and MessagePack 1,130, both rejected.

One of one selected FDEs qualifies, zero raw-identical. 645/699 bytes
match raw and all 643 outside 14 four-byte PC32, PLT32 or GOTPCREL
fields with addend -4 agree. CFI and the 24-byte LSDA agree. Only
this FDE matches among same-length bodies. The checker verifies the
ordered target destinations, GOT pointees, error text and unwind PLT
binding. Redirecting the first call passes masking alone and fails
the binding check. A one-byte shift, both length changes by one and
5,592 single-bit changes all fail. [census.json](census.json) retains
the hashes, operands, raw differences and helper records.
[bodies.bin](bodies.bin) contains the full compiled visitor.

Seven direct helper bodies agree outside their own relocation fields,
including the seed (174/189 raw), builder (386/428) and all three
cleanup targets. The seed leads to the Annotation reader (5,390/5,712).
Builder and reader CFI match with 44 and 216 equal LSDA bytes. The
MessagePack companion reproduces the earlier compiled body exactly.
Neither that companion nor any helpers receive additional credit.

The integer key reader is 175 vs 184 bytes and growth 88 vs 100.
The nested peek-error path differs. Recursive destination checks,
complete data and vtable identity, personality, allocator and final
link layout remain open. No gate change. Next isolate 0x1dbe640
with additional integer map key specializations.

## Reproduce

From repository root on Linux x86-64 with cached locked dependencies,
Python 3.12.3, pyelftools 0.33, GNU binutils and rustc 1.95.0.
Use fresh directories. No captured or probe executable is run.

```sh
set -eu
d=research/work-items/RE-001-foundation-annotation-json
python3 -B research/work-items/RE-001-foundation-map-json/stage.py work/rows15
CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=4 RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' \
  cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
  --manifest-path work/rows15/Cargo.toml --target-dir work/rows15a
for i in a b; do taskset -c 0-4 bash "$d/build.sh" work/jsonann26$i work/rows15a 5; done
taskset -c 0-4 bash "$d/build.sh" work/jsonann26neg work/rows15a 6
python3 -B "$d/census.py" work/jsonann26a work/jsonann26b work/jsonann26neg >work/jsonann-replay.log
cmp "$d/offline.log" work/jsonann-replay.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x27a3a60 --stop-address=0x27a3d1b artifacts/node/115/hl-node
```

Append --write to the census command to regenerate census.json and
bodies.bin. Register once via `python3 -B "$d/register.py"` before
`make catalogue`.

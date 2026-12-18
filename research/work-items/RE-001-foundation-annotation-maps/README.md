# RE-001 #3906 · PerpDex annotation map

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline ba7c4626f7. Static analysis only. Which map has a
120-byte row, a value destructor at offset eight and the key name Perp?

## Observations

All addresses are ELF virtual addresses. The [foundation inventory](../RE-001-node115-foundation-owner-evidence/functions.tsv)
identifies the duplicate-key visitors. The [MessagePack parent](../RE-010-i3919-exchange-decoder-links/)
at 0x19fd1b0 calls 0x1c28a60 at 0x19fd611 and 0x19ff019.
At 0x1c28b95 it enters the full FDE [0x27a1da0, 0x27a21d1).
The compare and conditional move at 0x27a1db9..0x27a1dc9 cap the initial
reservation at 0x2222 rows (floor of 1 MiB / 120). A zero count skips
allocation. The initial allocation at 0x27a1dd4 and row copy at 0x27a1e25
both multiply by 0x78. The length at 0x27a1ea5 and pointer at 0x27a1eb2
pass the four bytes `Perp` at 0x45a0d0 to 0x17d0760. The next call
at 0x27a1eda reaches 0x1917dc0. On error, 0x27a211f adds eight to the
row pointer before 0x230ac20 and 0x27a2138 advances by 120. A first
word of 0x8000000000000001 from the builder at 0x2dae0d0 selects the
13-byte string `duplicate key` (0x5f7454) and 0x18bdb30.

The [JSON PerpDex reader](../RE-001-node115-state-json-readers/) at
0x1ee7330 calls 0x2d5c5d0 twice, leading to the second map at 0x27a3a60.
It shares the builder and destructor. Its value seed 0x1dbb230 calls
0x1f58e60. The reference at 0x1f5a06a selects vtable 0x6426810.
Its +24 relative relocation resolves to 0x27736d0, whose formatter
loads `struct Annotation` from 0x7b9873. Both value readers reference
the one-byte names l, c, d, n and k. The [offline log](offline.log)
records the parent calls, field references and ordered operands.

## Inference and implementation

The two paths support Perp to Annotation. [The probe](src/lib.rs)
uses the Perp and Annotation types of the locked [state harness](../RE-001-foundation-map-json/stage.py)
and the [map implementation](../RE-001-node115-foundation-smallmap-content-wave5/small_map/src/de.rs)
with visit_map kept out of line. The model reads timestamp, category,
description, optional display name and keywords. The row size is asserted
at compile time. Names, aliases, defaults and timestamp parsing remain
model assumptions beyond the observations above.

Two builds gave identical post-ThinLTO objects for all four probe units
and the type library unit containing vector growth. One MessagePack FDE
is relocation-qualified, zero raw-identical bodies. The raw comparison
is 1,010/1,073 bytes equal. All 1,009 bytes outside 16 four-byte PC32,
PLT32 or GOTPCREL fields (addend -4) agree. The CFI instructions and
24 LSDA bytes agree. Only this target FDE passes the mask at this size.
The checker also pins ordered destinations, both literals, GOT pointees
and the unwind PLT symbol. A redirected operand still passes the mask
but fails the destination check. A one-byte shift, both one-byte length
changes and all 8,584 individual bit flips fail.

Six distinct helper bodies agree outside relocation fields, with no
additional credit. They cover the key reader, builder, duplicate error
constructor and cleanup of the value, pair and vector. The value reader
is 8,970 vs 8,963 bytes and vector growth 88 vs 100. The JSON map is
882 vs 699 bytes. With six codegen units both map visitors fall 16 bytes
short (1,057 and 683). These mismatches are excluded. The comparison
does not establish recursive helper bindings, allocator and panic paths,
personality, final link placement or whole-node identity. No gate change.
Next isolate the JSON cleanup loop at 0x27a3c20, which advances to the
value before calling its destructor.

## Reproduce

From repository root on Linux x86-64 with the locked crates cached.
Python 3.12.3, pyelftools 0.33, GNU binutils and rustc 1.95.0. Use fresh
output directories. The cargo step supplies the dependency rlibs. No
probe or captured executable is run.

```sh
set -eu
d=research/work-items/RE-001-foundation-annotation-maps
python3 -B research/work-items/RE-001-foundation-map-json/stage.py work/rows15
CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=4 RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' \
  cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
  --manifest-path work/rows15/Cargo.toml --target-dir work/rows15a
for i in a b; do taskset -c 0-4 bash "$d/build.sh" work/rmp25$i work/rows15a 4; done
taskset -c 0-4 bash "$d/build.sh" work/rmp25neg work/rows15a 6
python3 -B "$d/census.py" work/rmp25a work/rmp25b work/rmp25neg >work/annotation-replay.log
cmp "$d/offline.log" work/annotation-replay.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x27a1da0 --stop-address=0x27a21d1 artifacts/node/115/hl-node
```

Append --write to the census invocation to regenerate census.json and
bodies.bin. Register once with `python3 -B "$d/register.py"` before
`make catalogue`.

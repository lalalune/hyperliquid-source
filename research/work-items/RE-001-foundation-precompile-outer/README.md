# RE-001 #3906 · Archive precompile calls by address

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static work on bf7b68e049 plus the earlier foundation packets.
Can the MessagePack map path of the [archive precompile field](../RE-009-node115-archive-block-payloads/)
be rebuilt with the same value reader and cleanup as its array peer?

## Observations

The .text FDE spans 0x2799980–0x2799d8c, exclusive end. Dispatcher
0x18c9bc0 calls it at 0x18c9cf5 and the [array visitor](../RE-001-node115-precompile-map-27fb8e0/)
at 0x18c9da3. The map calls 0x1b772a0 at 0x2799a49 and 0x1bca080
at 0x2799aa1. The array arm reaches the latter through 0x19505d0
at 0x1950832. Both visitors reference the same row operations.

| Operation | Map site | Array site | Destination |
|---|---|---|---|
| Grow | 0x2799bad | 0x27fba69 | 0x64e66e8 → 0x43bbe90 |
| Build | 0x2799bfa | 0x27fbab0 | 0x2da77c0 |
| Drop initialized rows | 0x2799cd8 | 0x27fbb38 | 0x2324580 |
| Custom error | 0x2799d19 | 0x27fbb66 | 0x18bdb30 |
| Drop pair | 0x2799d64 | 0x27fbbb4 | 0x277b6d0 |
| Drop vector | 0x2799d79 | 0x27fbbc9 | 0x277cbf0 |

## Interpretation and controls

The [probe](src/lib.rs) adapts the repository's array model. It uses
alt_evm_primitives::Address for the 20-byte key and the state decoder's
L1Map for the nested result. Outer rows occupy 56 bytes and inner rows
88. The two map implementations model different compiler contexts.
Original wrapper names and crate boundaries remain uncertain.

Two builds agree on all six row objects. The visitor has 969/1036
raw bytes equal and 968/968 equal outside 17 four-byte PC32, PLT32
and GOTPCREL fields with addend -4. The [replay](census.py) checks
every operand, GOT target, unwind PLT, duplicate key literal at
0x5f7454, CFI instructions and 60 LSDA bytes. No other equal-length
FDE passes the mask. Five units produce 1041 bytes, passing the slice
pointer and count to drop_in_place where the six-unit build passes
a vector reference. Redirecting row cleanup to pair cleanup or growth
to allocation passes the mask and fails destination validation. A
one-byte shift, extension, truncation and 8,288 bit flips all fail.

## Reproduce

From repository root with Linux x86-64, rustc 1.95.0, pyelftools 0.33,
Python 3.12.3 and GNU binutils. Use fresh directories. Neither captured
artifacts nor compiled probes are executed.

```sh
set -eu
d=research/work-items/RE-001-foundation-precompile-outer
python3 -B research/work-items/RE-001-foundation-map-json/stage.py work/rows15
CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=4 RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' \
  cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
  --manifest-path work/rows15/Cargo.toml --target-dir work/rows15a
for i in a b; do taskset -c 0-4 bash "$d/build.sh" work/precompile28$i work/rows15a 6; done
taskset -c 0-4 bash "$d/build.sh" work/precompile28neg work/rows15a 5
python3 -B "$d/census.py" work/precompile28a work/precompile28b work/precompile28neg >work/precompile-replay.log
cmp work/precompile-replay.log "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2799980 --stop-address=0x2799d8c artifacts/node/115/hl-node
```

Use --write to regenerate bodies.bin and census.json. Register once on
the base with `python3 -B "$d/register.py"` and `make catalogue`.

## Remaining gaps

The address reader, grow, custom error and vector drop agree outside
their own fields at 2055, 100, 122 and 86 bytes. The inner dispatcher
is 2074 vs 2073 bytes, builder 475 vs 469, row cleanup 308 vs 404
and pair cleanup 225 vs 298. No helper or array credit. Transitive
relocations, runtime bindings, personality and whole-ELF placement
remain open. One relocation-qualified visitor. No gate change.

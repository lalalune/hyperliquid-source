# RE-012 · jump tables of three node-runtime RE-008 decoders equal a build (issue #3927)

- Component: node-runtime. Target: Linux x86-64 `artifacts/node/115/hl-node` #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured node is read, never run.
- Status: **partial**. 39 data objects (6,676 B of `.rodata` jump tables) that only node-runtime code uses now
  compare equal to a build: 11 (5,704 B) of three RE-008 decoders and 28 (972 B) of twenty-two windows of ten other
  packets (window mode, 2026-12-22 and 2026-12-23). No window is registered and no gate is changed.

## Method

`jumptables.py` takes the node-runtime windows of `RE-008-alt-state-type-decoders` that use jump tables, finds each
registered body (by `body_sha256`) in the post-ThinLTO objects of its own build (`build.sh` of that packet), and reads
every relocation field that points into a `.rodata` section with relocations. The compiled cells give, for each
offset in the table, the arm offset from the function start (the RE-007 `extract.py` rule; its ELF reader is reused).
The node table address is read from the node operand (P + 4 + rel32). A table is equal when every node cell
`int32[T + offset] + T` equals window start + compiled arm offset. Covered bytes are mapped onto the data objects of
`RE-012-node115-node-runtime-data-inventory`.

## Result (offline.log, tables.json)

| Window | Build | Tables | Objects wholly equal | Bytes |
| --- | --- | ---: | ---: | ---: |
| 0x14aaab0 | misc-alerts | 3 | 0x45e084, 0x45e408, 0x45e450 | 1,872 |
| 0x14aeeb0 | misc-alerts | 3 | 0x45fad0, 0x45fe54, 0x45fe9c | 1,872 |
| 0x48c7510 | rmp-full | 5 | 0x80d3d8, 0x80d75c, 0x80d7a4, 0x80db28, 0x80db70 | 1,960 |

All 11 objects are exclusive to node-runtime and were open (0 B equal) in the data inventory. No cell differs.

## Observations, inferences, unknowns

- Observation (build setting): the RE-008 README reproduce line `build.sh misc work/b/misc-alerts --features alerts`
  leaves `CARGO_PROFILE_RELEASE_CODEGEN_UNITS` unset. On this host that build does not give the registered
  6,076 B body of `alt-state-type-14aaab0` (`census.py --verify` asserts). `cgu_sweep.sh` shows the unset build equals
  codegen-units=2 here, while 8, 16, 32 and 64 all give the registered body (sha256 5405ae4f...). RE-008's own
  offline.log records the build with `CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16`; with it all 66 RE-008 windows verify.
  The misc-alerts build used here sets it to 16.
- Inference: a cell run continues into the following tables of the same function (the compiled section holds them
  contiguously); each table is relative to its own start, so one field can check several objects. The byte count is
  the union, not a sum.
- Unknown: why the unset build partitions like 2 codegen units on this host (cargo's release default is 16).

## Window mode: twenty-two windows of ten other packets (tables-windows.json)

Their compiled body hash is not in one census, so `--window=START:OBJECT_DIR` takes every function of every `*.o`
below the build directory whose length equals the registered window and whose bytes equal the node bytes outside its
relocation fields (4 bytes each; also the 3 bytes before a GOTPCREL(X), TLSGD, TLSLD or GOTTPOFF field, which the linker
may relax). Exactly one distinct body must qualify; the table check above then runs on it unchanged.

| Window | Packet build | Tables | Objects wholly equal | Bytes |
| --- | --- | ---: | --- | ---: |
| 0x40fb430 | RE-002-node115-elf-json-struct-readers | 1 | 0x7c1550 | 200 |
| 0x526b810 | RE-002-node115-elf-json-struct-readers | 1 | 0x9200f4 | 36 |
| 0x2e071c0 | RE-012-node115-channel-forwarder-workers | 3 | 0x616080, 0x616094, 0x6160a4 | 52 |
| 0x2e075f0 | RE-012-node115-channel-forwarder-workers | 3 | 0x6160b4, 0x6160c8, 0x6160d8 | 52 |
| 0x5a71040 | RE-012-node115-channel-forwarder-inlined | 3 | 0x93970c, 0x939720, 0x939730 | 52 |
| 0x2ab0680 | RE-012-i3927-node-runtime-first-party-logic-wave12 | 1 | 0x60381c | 52 |
| 0x2c96b90 | RE-012-i3927-node-runtime-first-party-logic-wave12 | 1 | 0x60b3f0 | 52 |
| 0x2c864a0 | RE-012-i3927-node-runtime-first-party-logic-wave12 | 1 | 0x60b010 | 32 |
| 0x2c89e20 | RE-012-i3927-node-runtime-first-party-logic-wave12 | 1 | 0x60b030 | 32 |
| 0x5623270 | RE-012-i3927-node-runtime-first-party-logic-wave12 | 1 | 0x927eac | 32 |
| 0x5625de0 | RE-012-i3927-node-runtime-first-party-logic-wave12 | 1 | 0x927ecc | 32 |
| 0x1702c60 | RE-002-node115-serde-family-b (second+content:16) | 1 | 0x47e12c | 132 |
| 0x157af30 | RE-008-node115-artifact-map-decoders (artifacts) | 1 | 0x467c0c | 32 |
| 0x15001f0 | RE-009-node115-indexed-artifact-typed | 1 | 0x46567c | 20 |
| 0x1543bc0 | RE-002-node115-harness-rematch-05 (RE-008 artifacts harness) | 1 | 0x466c98 | 16 |
| 0x1549760 | RE-002-node115-harness-rematch-05 (RE-008 artifacts harness) | 1 | 0x466d00 | 16 |
| 0x57c3800 | RE-002-node115-harness-rematch-05 (RE-008 artifacts harness) | 1 | 0x935148 | 16 |
| 0x57c3d80 | RE-002-node115-harness-rematch-05 (RE-008 artifacts harness) | 1 | 0x9351b0 | 20 |
| 0x57d1bd0 | RE-002-node115-harness-rematch-05 (RE-008 artifacts harness) | 1 | 0x935234 | 16 |
| 0x2abfa20 | RE-012-node115-node-runtime-p01-probes | 1 | 0x603d64 | 24 |
| 0x5aaa810 | RE-005-node115-m-serialization-a (wire.rs, replay.py flags) | 1 | 0x939ef0 | 28 |
| 0x5aaac40 | RE-005-node115-m-serialization-a (wire.rs, replay.py flags) | 1 | 0x939f0c | 28 |

Builds of 2026-12-23: each packet's own `build.sh` (serde-family-b, artifact-map, indexed-artifact, RE-008 `artifacts`
for the rematch-05 windows, whose census names that harness); p01-probes and wave12 are built as their verify.py
builds them, plus `RUSTFLAGS="-C save-temps"` to keep the objects. With
`--json`, window mode merges into tables-windows.json (tables of windows not named in the run are kept).
No cell differs. Running the RE-008 mode again after the refactor gives a byte-identical tables.json (offline.log).

Negative results (offline.log):
- `0x5654bf0` (RE-012-node115-cli-structopt-derive build): no compiled body qualifies; not followed further.
- `0x2e464f0`, `0x5a2d540`, `0x5aaa0c0`, `0x564a710`, `0x564ad60`, `0x5a8a880`: no body in the wire.rs object; these
  windows come from placed-operand relocation waves that keep no build.
- `0x5a645e0` (RE-012-node115-node-runtime-rejection-poll): no body qualifies, and that packet's own
  `rebuild.py --objects OUT --check` fails ("Fresh compiler functions differ") with today's tree. Its probe builds
  `src/net-utils` and `src/bincode-fork` from the live tree, which changed after the packet (96 files since
  3e2f23bec8). Built against the sources of 3e2f23bec8 (`git archive`), the packet check passes and both jump tables
  (0x939578, 0x939588, 32 B) are equal. They are not counted here: that reproduction needs the old commit.

## Reproduce

    P=research/work-items/RE-008-alt-state-type-decoders
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 $P/build.sh misc work/b/misc-alerts --features alerts
    $P/build.sh state work/b/rmp-full --features full
    D=x86_64-unknown-linux-gnu/release/deps
    python3 research/work-items/RE-012-node115-node-runtime-jump-tables/jumptables.py misc-alerts=work/b/misc-alerts/$D rmp-full=work/b/rmp-full/$D

    W=research/work-items
    bash $W/RE-002-node115-elf-json-struct-readers/build.sh work/b/ejsr
    bash $W/RE-012-node115-channel-forwarder-workers/build.sh work/b/cfw
    bash $W/RE-012-node115-channel-forwarder-inlined/build.sh work/b/cfi
    python3 $W/RE-012-node115-node-runtime-jump-tables/jumptables.py --json --window=0x40fb430:work/b/ejsr \
      --window=0x526b810:work/b/ejsr --window=0x2e071c0:work/b/cfw --window=0x2e075f0:work/b/cfw --window=0x5a71040:work/b/cfi
    RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --offline --locked --target-dir work/b/w12 \
      --manifest-path $W/RE-012-i3927-node-runtime-first-party-logic-wave12/harness/Cargo.toml
    python3 $W/RE-012-node115-node-runtime-jump-tables/jumptables.py --json --window=0x2ab0680:work/b/w12 \
      --window=0x2c96b90:work/b/w12 --window=0x2c864a0:work/b/w12 --window=0x2c89e20:work/b/w12 \
      --window=0x5623270:work/b/w12 --window=0x5625de0:work/b/w12
    bash $W/RE-002-node115-serde-family-b/build.sh work/b/sfb     # see the note below on its host linker
    bash $W/RE-008-node115-artifact-map-decoders/build.sh artifacts work/b/am
    bash $W/RE-009-node115-indexed-artifact-typed/build.sh work/b/iat
    bash $W/RE-008-alt-state-type-decoders/build.sh artifacts work/b/ata
    RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --offline --locked --target-dir work/b/p01 \
      --manifest-path $W/RE-012-node115-node-runtime-p01-probes/harness/Cargo.toml
    R=x86_64-unknown-linux-gnu/release/deps
    python3 $W/RE-012-node115-node-runtime-jump-tables/jumptables.py --json --window=0x1702c60:work/b/sfb/second+content-16/$R \
      --window=0x157af30:work/b/am/$R --window=0x15001f0:work/b/iat/$R --window=0x1543bc0:work/b/ata/$R \
      --window=0x1549760:work/b/ata/$R --window=0x57c3800:work/b/ata/$R --window=0x57c3d80:work/b/ata/$R \
      --window=0x57d1bd0:work/b/ata/$R --window=0x2abfa20:work/b/p01
    mkdir -p work/b/msa && rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Crelocation-model=pie -Clto=off \
      -Ccodegen-units=1 $W/RE-005-node115-m-serialization-a/wire.rs --crate-type=rlib --emit=obj -o work/b/msa/wire.o
    python3 $W/RE-012-node115-node-runtime-jump-tables/jumptables.py --json --window=0x5aaa810:work/b/msa --window=0x5aaac40:work/b/msa

Note (observation, 2026-12-23): `RE-002-node115-serde-family-b/build.sh` sets the x86_64 target linker to `true`; with
host = target that linker is also used for build scripts and proc-macros, so the build stops at `quote`'s build script
("never executed"). Here it was run with a `true` earlier in PATH that runs `cc` only for build scripts and
`-shared` links and exits 0 otherwise. The compared objects are the same post-ThinLTO objects either way.

Test: `tests/test_node_runtime_jump_tables_115.py` checks tables.json and tables-windows.json against the node bytes
without a build.

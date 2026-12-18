# RE-001 #3906 · Four map readers with optional string values

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference c63211e846. Can a single Rust type reproduce all four map
visitors calling 0x2dacee0, and which alternate bodies would a
relocation mask alone admit? All coordinates are ELF VAs. Ends are
exclusive.

## Observations

| FDE | Visitor | Caller / call | Raw equal | Equal outside fields | Rejected twin |
|---|---|---|---:|---:|---|
| 0x278aeb0–0x278b287 | MessagePack | 0x1c00700 / 0x1c00835 | 904/983 | 903/903 | 0x27b79b0 |
| 0x278dc20–0x278dec6 | Content with JSON errors | 0x1fbd640 / 0x1fbd7c7 | 624/678 | 622/622 | 0x27a77a0 |
| 0x279af40–0x279b1e8 | Content with MessagePack errors | 0x1fc0070 / 0x1fc01b6 | 625/680 | 624/624 | 0x2795040 |
| 0x27be340–0x27be70f | JSON StrRead | 0x2d67a00 / 0x2d67c35 | 893/975 | 891/891 | 0x27b39f0 |

The [VoteGlobalAction labels](../RE-008-alt-global-votes/) at
0x643f1a8 and the signed relative jump tables at 0x5fe344 and
0x5f9150 distinguish two families even though the four pairs are
equal after masking. The [raw output](offline.log) gives the table
bytes. For both JSON and MessagePack, indices 102 and 109
(`iii`, `ppp`) dispatch to this family. Index 100 (`ggg`) selects
the alternate visitors. All three MessagePack arms load the 14 bytes
`UnvalidatedMap` at 0x5ef102.

In 0x2943460, calls at
0x29437d3 and 0x29439f8 lead to 0x2d67a00, followed on success by
ECX tags 0x81 and 0x7a. The call at 0x2944c13 leads to 0x2d98c00
and the other JSON visitor, with tag 0x78. In 0x2871710 two calls
reach 0x17c8b10 then 0x1c00700. A third reaches 0x17d2aa0 then
0x1a0d880, whose map arm also belongs to the other builder.

At 0x278af88 the key name length is eleven and the reference at
0x278af93 selects `Unvalidated` at 0x5f174d. The MessagePack
and two Content readers cap allocation at 0x5555 entries, floor
of 1 MiB divided by 48. JSON starts with zero capacity.
All four advance cleanup by 0x30 and skip non-positive capacities
for the second buffer. In the MessagePack reader these instructions
are at 0x278b1a0 and 0x278b1c2. All use the same 13-byte duplicate
key text at 0x5f7454 and tuple and vector cleanup at 0x277c0d0
and 0x277d7d0.

## Implementation and comparison

The [probe](src/lib.rs) uses the [existing wrapper](../RE-008-alt-state-type-decoders/harness/state/l/src/lib.rs)
and [map implementation](../RE-001-node115-foundation-smallmap-content-wave5/small_map/src/de.rs).
The key is modeled as Unvalidated over a local String newtype, with
an optional instance of that type as value. Coin is a layout name.
The original inner types, business meanings, validation and ordering semantics
are unresolved. The [build](build.sh) keeps visit_map out of line.
Two rustc 1.95.0 ThinLTO runs with four codegen units agree on all
four probe objects. Eight units give 993, 649, 685 and 968 bytes
in table order. None qualifies.

Four full post-LTO functions agree with complete #115 FDEs outside
69 four-byte object relocations (PC32, PLT32 or GOTPCREL with addend
-4). Raw 3,046/3,316, outside 3,040/3,040, zero raw-identical bodies.
CFI instructions and 132 LSDA bytes agree. [bodies.bin](bodies.bin)
retains unmodified bytes. [census.json](census.json) gives all fields,
raw difference offsets, bindings and helper results.

The [checker](census.py) tests every same-size FDE at its own PC.
The four rejected twins call 0x2da67e0 instead of 0x2dacee0 and
use slot 0x64e6670 instead of 0x64e6528, although both slots point
to 0x43bc3d0. JSON also calls 0x22a7380 instead of 0x22a5e00.
Only the group reached twice from each of the two direct dispatchers
is selected. The probe alone cannot resolve the twin type identities.
A redirected first edge passes masking but fails the destination test.
Shifts, extension, truncation and 26,528 single-bit flips fail.

## Results and limitations

Growth, pair and vector drop, MessagePack duplicate error and
0x21e36b0 Content next_entry_seed agree outside their fields.
The local drop calls bind in the originating codegen unit. The
following helper extents differ (compiler / target bytes).

| Helper | Lengths |
|---|---:|
| 0x17cdd10 key | 602 / 697 |
| 0x17bbb80 option | 298 / 355 |
| 0x21e3330 Content entry | 657 / 443 |
| 0x1db99f0 JSON key | 439 / 265 |
| 0x22a5e00 JSON value | 370 / 354 |
| 0x1d75420 peek_error | 207 / 102 |
| 0x2e322d0 JSON duplicate error | 110 / 123 |
| 0x2dacee0 builder | 431 / 435 |

The JSON read.rs Location at 0x64229e8 differs in path and line
(597 / 570). Recursive calls, allocator, panic handling, personality,
vtables and final link layout remain open. No helper or twin credit,
no gate change. Next distinguish the two builders via their separate
tree construction calls at 0x2dad036 and 0x2da6936.

## Reproduce

From the repo root on Linux x86-64 with cached dependencies,
Python 3.12.3, pyelftools 0.33, binutils and rustc 1.95.0.
Use fresh output directories. No captured or probe executable runs.

```sh
set -eu
d=research/work-items/RE-001-foundation-option-string
python3 -B research/work-items/RE-001-foundation-map-json/stage.py work/rows15
CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=5 RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' \
  taskset -c 0-4 cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
  --manifest-path work/rows15/Cargo.toml --target-dir work/rows15a
for i in a b; do taskset -c 0-4 bash "$d/build.sh" work/opt27$i work/rows15a 4; done
taskset -c 0-4 bash "$d/build.sh" work/opt27neg work/rows15a 8
python3 -B "$d/census.py" work/opt27a work/opt27b work/opt27neg >work/opt-replay.log
cmp "$d/offline.log" work/opt-replay.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x278aeb0 --stop-address=0x278b287 artifacts/node/115/hl-node
```

Use --write on the census command to regenerate census.json and bodies.bin.
Register with `python3 -B "$d/register.py"` before `make catalogue`.

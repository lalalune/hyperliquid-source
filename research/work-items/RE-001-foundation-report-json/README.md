# RE-001 #3906 · Which validator map reads version reports?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis of the node only, baseline 3e53cc79c5.
The [owner evidence](../RE-001-node115-foundation-owner-evidence/functions.tsv)
assigns the duplicate-key visitor to foundation. Only that visitor is counted.

## Evidence

In ELF VAs, 0x2d5f8b5 inside 0x2d5f680 calls the full FDE
[0x27a3430, 0x27a3722). The imul at 0x27a3485 scales by 56
and the frees at 0x27a3665 and 0x27a370e use the same stride.
The key call at 0x27a3517 reaches 0x285f6c0. The value path
is 0x27a355f to 0x1dbcd70 then 0x1dbce00 to 0x1f2feb0.
The duplicate case at 0x27a36dd loads the 13 bytes at 0x5f7454.

[paths.py](paths.py) follows the compiler relocations to the
182-byte value seed and the 2,167-byte structure reader. Both
match outside their own relocation fields. The latter uses the
time and version literals at 0x459e8c and 0x5d359e. Descriptor
0x6421f88 points to 0x5d39f2, "struct PublisherVisorVersionReport
with 2 elements". The vtable at 0x6426150 has method 0x2c7d530
at +24. Its 25 bytes match outside a single verified string
reference. The structure reader's CFI and 92-byte LSDA agree.
See [offline.log](offline.log) for hashes, fields, destinations
and the actual object and ELF bytes of the formatting method.

## Implementation and controls

[stage.py](stage.py) instantiates the [existing Rust model](../RE-002-node115-serde-family-b/harness/l/src/misc.rs)
in the [map harness](../RE-001-foundation-map-json/). CValidator
and the optional H160 are layout hypotheses. The string evidence
identifies the record, but the key call alone cannot distinguish
all address wrappers. The other two contexts are negative results.
The [optional OrderCore size](../RE-008-alt-order-tuple-decoders/harness/l/src/book.rs)
restores a 224-byte row but gives 868 vs 875 bytes at 0x27a1370.
BookUserState gives a 136-byte row and 788 vs 826 bytes at
0x279c540 where the node scales by 112. Neither is counted.

One relocation-qualified body and zero raw-equal bodies. 717/754
raw bytes and all 714 outside ten four-byte PC32, PLT32 and
GOTPCREL fields agree. Each addend is -4. The visitor CFI and
20-byte LSDA match. Tests reject a redirected call, one-byte
shift, both one-byte length changes and all 6,032 bit flips.
Only the selected FDE has both its layout and its destinations.

## Reproduction

Linux x86-64, Python 3.12.3, pyelftools 0.33, GNU binutils, rustc
1.95.0. From the repository root, use fresh paths. The first build
supplies the existing locked rlibs. The two passes independently
compile the library and ThinLTO binary in separate output directories.
Keep the source path fixed. Changing work/s18pb to work/s18pc
changed whole-object hashes, including units 00 and 03, though the
visitor body hash remained b3ddab3fa4e8c8b076b1e7feb282194f7e93680528539a457978637ccecbeb76.
No probe or captured binary is executed.

```sh
set -eu
d=research/work-items/RE-001-foundation-report-json
python3 -B research/work-items/RE-001-foundation-map-json/stage.py work/rows15
CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=4 RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' \
  cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
  --manifest-path work/rows15/Cargo.toml --target-dir work/rows15a
python3 -B "$d/stage.py" work/s18pb
bash "$d/build.sh" a work/rows15a
bash "$d/build.sh" b work/rows15a
python3 -B "$d/census.py" work/report-obj-a work/report-obj-b >work/report.log
cmp work/report.log "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x27a3430 --stop-address=0x27a3722 artifacts/node/115/hl-node
```

Append --write to census.py to regenerate census.json and bodies.bin.
Register with `python3 -B "$d/register.py"` and `make catalogue`.

## Open

The constructor at 0x2da98b0 is 444 vs 441 bytes. No helper
or twin credit. Allocator and panic paths, deeper reader calls,
source locations, personality, link placement and whole-component
identity are open. No gate change. Next isolate how the row
destructor influences the cleanup blocks in 0x27a1370.

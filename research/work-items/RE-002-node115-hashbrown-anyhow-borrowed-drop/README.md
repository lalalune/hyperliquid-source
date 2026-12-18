# RE-002. Anyhow borrowed message destructor

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The Rust core destructor at `0x29f4e40..0x29f4ea5` matches 81 of 101
[compiler bytes](bodies.bin) directly. All 81 bytes outside the five
four-byte relocation fields agree. The compiler fields remain zero.
This is one relocation-qualified function with no literal credit.

## Receiver and source

Both the Display table at `0x64449d8` and the Error table at
`0x64449f8` select the destructor for the same 72-byte, eight-aligned
receiver. The Anyhow helper table at `0x6444be8` leads to the latter
through object_boxed. Its object_ref points to the 16-byte inner Error
table at `0x6444458`. The object_downcast constant agrees with the
borrowed string TypeId `6d5dcbd62c50eb637841a657711b8bb9` in memory
order. The corresponding inner and outer wrapper constants both
differ. The owned String table at `0x6444bb8` selects a different
80-byte receiver. [Replay](rebuild.py) follows these routes from
the Rust compiler's own table layouts and checks the native slots
independently. [Records](records.json) preserve both receivers and
both sets of compiler comparisons.

The [Rust probe](probe.rs) uses Anyhow 1.0.86 and tikv-jemallocator
0.6.0 from the locked Wave 20 A thinlto_sv1 dependencies. The [60
profiles](profiles.tsv) vary receiver sets, codegen units and compiler
settings. Two builds produce identical 101-byte bodies before replay
opens the target. Both use three codegen units, panic=abort and forced
unwind tables. The selected pair includes the String and borrowed
constructors. The other adds Backtrace cleanup. The CIE agrees byte
for byte. The 36-byte FDE has identical extent and CFA instructions.
Its CIE and initial PC references are checked separately.

## Rejections and limits

The regular unwind build with four codegen units yields a 92-byte
destructor. It matches the [other borrowed site](../RE-002-node115-hashbrown-anyhow-message-drops/)
but fails here. Conversely, the abort profile misses the lengths
of both object_drop and object_drop_front helpers for both receivers
and the owned String destructor. The Vec helper at `0x2325e00` is
246 bytes long. The abort candidate has 245 bytes. Only the regular
unwind candidate agrees outside its own relocation. These observations
preclude a single matching profile or complete call graph claim.

The other four fields reach sdallocx, the invalid Once state diagnostic,
the futex source location and panic_fmt. The replay checks the full
literal, location and GOT entries without rewriting any operand.
A change at any byte of the compiler body must alter its hash. Only
the 20 field bytes survive the qualified comparison. Truncation and
extension must fail the extent check. The [offline log](offline.log)
covers both compiler roots. The original crate version, panic strategy,
linked bytes and whole-ELF identity remain open. No gate changes.



## Offline replay

Run on Linux x86-64 with Rust 1.95.0 and pyelftools 0.33. Use a fresh
build directory for each replay. The [offline log](offline.log) records
the two retained compiler roots. The probe and captured node stay unexecuted.

```sh
set -eu
p=research/work-items/RE-002-node115-hashbrown-anyhow-borrowed-drop
(cd "$p" && sha256sum -c MANIFEST.sha256)
h=research/work-items/RE-001-node115-wave20-unattributed-a-census/harness
mkdir -p work
build=$(mktemp -d "$PWD/work/anyhow-borrowed-drop.XXXXXXXX")
CARGO_TARGET_DIR="$build" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --manifest-path "$h/thinlto_sv1/Cargo.toml" --release --locked --offline \
    --target x86_64-unknown-linux-gnu
python3 -B "$p/rebuild.py" "$build"
```

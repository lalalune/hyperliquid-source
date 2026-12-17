# RE-002. Static Bytes dispatch slots

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The 53 static_is_unique and 55 static_drop functions here equal the
[compiler output](bodies.bin) across 214/214 raw bytes. Each full
STT_FUNC covers its executable section without relocations. Each target
covers its whole .text FDE. The short bytes by themselves are ambiguous.

## Evidence

The [replay](rebuild.py) reads the bytes crate from the locked
[Wave 20 A](../RE-001-node115-wave20-unattributed-a-census/)
thinlto_sv1 build. In bytes 1.11.1 the static storage table is
a 40-byte array of five function pointers. Compiler R_X86_64_64 records
supply the five roles, with a PC32 reference from static_clone back
to the same table. The native .rela.dyn entries are relative pointers.

| Slot | Function | Bytes | Observation |
| ---: | --- | ---: | --- |
| 0 | static_clone | 30 | LEA resolves to its own table in all 56 cases |
| 8 | static_to_vec | 120 | shared 0x161be20, raw 105/120 |
| 16 | static_to_mut | 153 | shared 0x161bd80, raw 141/153 |
| 24 | static_is_unique | 3 | xor eax,eax then ret |
| 32 | static_drop | 1 | ret |

The replay starts with every 30-byte function matching static_clone
outside its sole four-byte compiler field. Each of the 56 resulting
functions reads its own five-entry table. An independent search for
the adjacent pair of converters recovers the same table set. All
converter and clone bytes agree outside their compiler fields. These
three functions are context only. Cross-pairing a clone with any
other table fails the self-reference check in all 3,080 combinations.

The [records](records.json) retain all 56 tables. The existing
[Bytes block](../RE-002-node115-bytes-block-link/) at 0x6403fc0
already covers both short methods. Two more is_unique functions are
also used for [AsyncWrite](../RE-002-node115-hashbrown-async-write-raw/)
at 0x15c3470 and 0x2e22480. These four previous records remain outside
the new total. Another 133 three-byte and 76 one-byte aliases lack
this table evidence and are excluded.

Sixty-six Wave 20 A rejections remain attached to the corresponding
records. They had ambiguous core::mem::drop or unty::type_equal
templates. The independent table evidence supports the narrower
roles here. The replay rejects 1,712 bit and 216 extent mutations.
The compiler version, complete package graph and any further roles
for these small methods in the original program remain open.

## Offline replay

Use Python 3.14 with pyelftools 0.33 and Rust 1.95.0 on Linux x86-64.
Repeat with a fresh directory. The [offline log](offline.log) covers
both retained compiler roots. No node or probe execution is required.

```sh
set -eu
p=research/work-items/RE-002-node115-hashbrown-bytes-static-raw
(cd "$p" && sha256sum -c MANIFEST.sha256)
h=research/work-items/RE-001-node115-wave20-unattributed-a-census/harness
mkdir -p work
build=$(mktemp -d "$PWD/work/bytes-static-raw.XXXXXXXX")
CARGO_TARGET_DIR="$build" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --manifest-path "$h/thinlto_sv1/Cargo.toml" --release --locked --offline \
    --target x86_64-unknown-linux-gnu
python3 -B "$p/rebuild.py" "$build"
```

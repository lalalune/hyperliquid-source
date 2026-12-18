# RE-002. Anyhow Debug and native-tls Display dispatch

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Nine full six-byte FDEs delegate formatting through two GOT slots.
The [unmodified compiler sections](bodies.bin) match 19 of 54 bytes,
including one coincidentally equal field byte. The 18 opcode bytes
all agree. No complete function is raw equal.

| Compiler method | Native Error slot | Error tables | FDEs | GOT | Destination |
| --- | ---: | ---: | ---: | --- | --- |
| anyhow ErrorImpl Debug | 24 | 46 | 8 | 0x64dfc18 | 0x14566a0 |
| native-tls Error Display | 32 | 3 | 1 | 0x64eb0b0 | 0x475c850 |

## Disambiguation

The methods have identical unlinked instructions. Each contains
one GOTPCREL field at offset 2. The [verifier](rebuild.py) follows
the named compiler relocation to its separately compiled formatter
in the locked [sv1](../RE-002-node115-thinlto-std-vendor-census/sv1/)
build. The Anyhow Debug section in log4rs has nine aliases. All
delegate to the same helper. Individual inner types remain open.

For each formatter the verifier compares the complete unlinked
helper against all native FDEs of the same extent. The 1,073-byte
Anyhow helper has a single qualifying entry with all 933 nonfield
bytes equal. The 489-byte native-tls helper has a single qualifying
entry with all 429 nonfield bytes equal. Neither helper receives
new credit. Each has one relative GOT entry. Only tail jumps
resolving to that slot proceed to table checks. No native field is
inserted into the archive.

All references from relative relocations in `.data.rel.ro` lead to
the expected slots in paired Error and Display tables. Replay checks
the receiver layout, shared destructor and Display method, default
description text and presence of the Error methods. It records the
native type identifiers. Exact original library releases and the
complete link remain unresolved.

## Controls

The [records](records.json) keep all 69 rejected helper candidates,
239 rejected tail-jump comparisons across the two families and four
prior Wave 20 A negatives. Each of 144 individual opcode bit
changes breaks the instruction comparison. Each of 288 field bit
changes passes that comparison but changes the GOT destination.

## Offline replay

Use Linux x86-64, Python 3.14 with pyelftools 0.33 and rustc 1.95.0.
Repeat in a fresh target directory to reproduce the [paired check](offline.log).
The verifier reads the compiler objects and captured ELF statically.

```sh
set -eu
p=research/work-items/RE-002-node115-hashbrown-error-tail-dispatch
(cd "$p" && sha256sum -c MANIFEST.sha256)
h=research/work-items/RE-002-node115-thinlto-std-vendor-census/sv1
mkdir -p work
build=$(mktemp -d "$PWD/work/tail-dispatch.XXXXXXXX")
CARGO_TARGET_DIR="$build" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --manifest-path "$h/Cargo.toml" --release --locked --offline \
    --target x86_64-unknown-linux-gnu
python3 -B "$p/rebuild.py" "$build"
```

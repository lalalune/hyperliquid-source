# RE-002. Disambiguating the LengthLimitError drop slot

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Two Error tables share the strings `LengthLimitError` and
`length limit exceeded`. Which one owns the drop FDE at 0x243a240?
The one-byte return instruction alone cannot identify any owner.

| Error table | Display table | Size, alignment | Drop slots |
| --- | --- | --- | --- |
| 0x64305b0 | 0x6430590 | 8, 8 | Both point to 0x243a240 |
| 0x642fe78 | 0x642fe58 | 0, 1 | Both absent |

The first pair holds the only two references to this FDE in the
relative relocations of `.data.rel.ro`. The second pair is consistent
with the error held directly. Its layout and absent destructor rule
it out as a source of the drop slot.

## Reproduction and limits

The [probe](probe.rs) coerces references to boxed public errors to
Rust Error trait objects. Two separate compilations use http-body
0.4.6 and http-body-util 0.1.5 from the locked [Wave 2](../RE-002-node115-thinlto-wave2-census/)
builds. Each produces a drop symbol naming the selected concrete box
type. Both compiler sections equal the complete native FDE, with no
fields or byte adjustments. [One byte](bodies.bin) receives credit once
as rust-core glue. All other methods remain with their prior owners.

For each compilation the [verifier](rebuild.py) binds the compiler
Error and Display slots through their relocations, compares all eight
methods outside compiler fields and checks the Debug, Display and
default description strings. Twenty-five native pairs fail per
compilation. The [records](records.json) include these controls, both
TypeId mismatches and the prior Wave 20 A rejection. The two compiler
TypeIds also differ from each other. The receiver layout is consistent
with a boxed zero-sized error. Neither original dependency version
nor the unique concrete type can be inferred. Replay also rejects
all eight single-bit changes to the drop body and two length changes.

## Offline replay

Use Python 3.14 with pyelftools 0.33 and Rust 1.95.0 on Linux x86-64.
Build both Wave 2 harnesses into the same target directory. Repeat
in a fresh directory for an independent comparison. The [offline log](offline.log)
uses two retained Wave 2 roots. Each run recompiles both variants of
the probe in a fresh temporary directory. Neither executable runs.

```sh
set -eu
p=research/work-items/RE-002-node115-hashbrown-boxed-body-limit-drop
(cd "$p" && sha256sum -c MANIFEST.sha256)
h=research/work-items/RE-002-node115-thinlto-wave2-census
mkdir -p work
build=$(mktemp -d "$PWD/work/body-limit.XXXXXXXX")
for name in w2a w2b
do
    CARGO_TARGET_DIR="$build" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
        --manifest-path "$h/$name/Cargo.toml" --release --locked --offline \
        --target x86_64-unknown-linux-gnu
done
python3 -B "$p/rebuild.py" "$build"
```

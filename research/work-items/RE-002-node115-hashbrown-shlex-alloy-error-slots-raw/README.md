# RE-002. Error dispatch for Alloy and shlex

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Four full Rust core FDEs match [10 compiler bytes](bodies.bin)
without relocations or byte adjustments. The receiver evidence
comes from two different libraries. Both type IDs differ from
the compiler values. Exact original crate versions remain open.

## Evidence

The [probe](probe.rs) coerces two public error values to Rust
Error trait objects. It compiles against [Wave 2](../RE-002-node115-thinlto-wave2-census/)
alloy-consensus 1.7.3 and shlex 1.3.0. The [replay](rebuild.py)
checks all six source inputs from w2a and w2b and the probe digest.

An object-only compiler trial produced a pair of 21-byte Debug
methods and unresolved Display symbols. Replay retains this failed
control. The ThinLTO probe emits the expected 25-byte Debug and
Display methods in five pinned codegen units alongside the Error
methods. It uses the compiler sections before linking. The two
Error tables each reference a Display table that shares the same
Display method and receiver layout.

| Error table | Debug literal | Display literal |
| --- | --- | --- |
| 0x63f4e48 | InvalidSignatureS | signature S value is greater than `secp256k1n / 2` |
| 0x63f99c0 | Nul | cannot shell-quote string containing nul byte |

Each pair has one native counterpart matching all seven methods
outside compiler fields and carrying the expected Debug, Display
and default description strings. The [records](records.json)
retain two 128-bit TypeId differences, 48 rejected pair comparisons
and four prior Wave 20 A controls. The methods at offsets 48, 72
and 80 agree on the full bytes. Existing coverage at 0x14c5870
and 0x14c5890 is excluded. Replay also checks 80 single-bit flips
and eight extent mutations. No other code or data receives credit.

## Offline replay

Use Python 3.14 with pyelftools 0.33 and Rust 1.95.0 on Linux x86-64.
Build both Wave 2 harnesses into the same target directory. Repeat
in a fresh directory for an independent comparison. The [offline log](offline.log)
uses two retained Wave 2 roots. Each run recompiles both variants of
the probe in a fresh temporary directory. Neither executable runs.

```sh
set -eu
p=research/work-items/RE-002-node115-hashbrown-shlex-alloy-error-slots-raw
(cd "$p" && sha256sum -c MANIFEST.sha256)
h=research/work-items/RE-002-node115-thinlto-wave2-census
mkdir -p work
build=$(mktemp -d "$PWD/work/shlex-alloy.XXXXXXXX")
for name in w2a w2b
do
    CARGO_TARGET_DIR="$build" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
        --manifest-path "$h/$name/Cargo.toml" --release --locked --offline \
        --target x86_64-unknown-linux-gnu
done
python3 -B "$p/rebuild.py" "$build"
```

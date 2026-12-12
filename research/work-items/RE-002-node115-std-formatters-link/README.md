# RE-002 · Rust decimal parsing and core formatters

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [linked sections](linked-code.bin) reproduce all 6,378 bytes in 25
complete FDEs. The source objects agreed in 5,764 positions before
linkage. Fourteen existing rows advance to exact. Eleven new rows
add 291 bytes to the denominator. The [aligned image](linked-text.bin)
covers 0x1687260 to 0x168be60 exclusive, all 91 complete FDEs and
720 linker padding bytes, totaling 19,456 bytes. Sixty-six prior
matches receive no new credit. These include the contiguous
[Crossbeam epoch](../RE-002-node115-crossbeam-epoch-link/README.md)
run and [assertion helpers](../RE-002-node115-std-assert-link/README.md).

## Findings and controls

* The [probe](probe/src/main.rs) retains two dynamic Error objects.
  Its ParseIntError and AddrParseError Display implementations use
  the 11 absolute message pointers and two arrays of lengths present
  in the node. Both 40-byte FDEs match. The public sysroot archive's
  relative lookup tables produce different non-relocation bytes.
* The [verifier](rebuild.py) resolves the DecimalSeq helpers through
  prior exact bodies and GOT entries. It checks aligned 16-, 8- and
  4-byte constants, the contiguous punctuation runs and the complete
  [ByteStr switch](linked-jump.bin) in read-only data. Each of the
  four DisplayBuffer implementations has a distinct size and complete
  three-method vtable. The waker's two matching pointer tables occur
  immediately before the IPv6 buffer table.
* Six Hex methods with competing unlinked shapes are each checked
  against both digit tables. Lowercase wins at 0x16883e0, 0x1689530,
  0x168a430 and 0x168a590. Uppercase wins at 0x16896f0 and 0x168a5f0.
  The old case labels change at 0x1689530, 0x168a430 and 0x168a5f0.
  Several integer type names share code, including the usize/u64
  aliases at 0x16883e0. SocketAddr Debug and Display have identical
  linked bytes. Their assignment follows source order. The pointer
  Debug formatter at 0x168a4a0 also has multiple source aliases.
* The [comparison](linked-comparison.json) preserves 154 failed field
  shifts, 23 alternate placements, six opposite-case trials, four
  table-entry controls and two earlier Error implementations. Every
  final comparison is unmasked. Target instruction operands supply no
  field values. Neither the node nor any probe was run. This interval
  does not establish the original compiler invocation, complete data
  layout or whole-node equivalence.

## Offline replay

Use Rust 1.95.0 with its x86-64 Linux sysroot and LLD, GNU as and
ar, Python and pyelftools 0.33. Cache the locked crates first.
Resolve the [probe lock](probe/Cargo.lock) from a copy of the
[file-operation harness lock](../RE-002-node115-std-files-link/probe/Cargo.lock)
with `cargo +1.95.0 metadata --offline --format-version=1
--manifest-path "$p/probe/Cargo.toml"`.
Rust retains its [upstream notices](../RE-002-node115-std-census/rust-COPYRIGHT)
and [MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).
The [Rayon](../RE-002-node115-rayon-link/README.md) and
[Tokio](../RE-002-node115-tokio-runtime-link/README.md) source
pins, notices and build logs apply to shared inputs. The
[two offline replays](offline.log) use separate target directories.

```sh
p=research/work-items/RE-002-node115-std-formatters-link
base=research/work-items/RE-002-node115-tokio-runtime-link
rayon=research/work-items/RE-002-node115-rayon-link
assert=research/work-items/RE-002-node115-std-assert-link
d="$(mktemp -d)"
export CARGO_TARGET_DIR="$d/build" CARGO_BUILD_JOBS=1
cache="${CARGO_HOME:-$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f"
git show 548a6abdb8c0b6e1cdea1bd86c7c83e79198ed21:research/byte-windows.json > "$d/base.json"
git show e1cf3043beafed90ffe62bb7c58b364054d95124:research/byte-windows.json > "$d/latest.json"
bash "$base/compile.sh"
bash "$rayon/compile.sh"
bash "$assert/compile.sh"
bash "$p/compile.sh"
python3 -B "$p/rebuild.py" --target-dir "$CARGO_TARGET_DIR" --registry "$d/base.json" --latest "$d/latest.json" --crate "$cache/tokio-1.53.1.crate"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

# RE-002 · Rust assertions, panic methods and formatter dispatch

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [linked sections](linked-code.bin) reproduce 1,288 bytes in 19
complete FDEs, up from 1,108 matching raw positions. Five entries
advance to exact. Fourteen new entries add 475 bytes to the denominator.
The [combined spans](linked-text.bin) cover 34 FDEs including 15 earlier
exact methods and 186 generated padding bytes.

| Start | Stop, exclusive | FDEs | Bytes | Padding |
| --- | --- | ---: | ---: | ---: |
| 0x167bb81 | 0x167bc20 | 3 | 159 | 0 |
| 0x1680b70 | 0x1680eb0 | 14 | 832 | 68 |
| 0x1687260 | 0x16876b0 | 10 | 1,104 | 73 |
| 0x1688720 | 0x1688810 | 4 | 240 | 45 |
| 0x5c754da | 0x5c75579 | 3 | 159 | 0 |

## Findings and controls

* The [harness](probe/src/main.rs) retains the Option, usize and
  u64 assertion shims in the core unit. All three share their raw
  bytes with three std assertion shims. The [verifier](rebuild.py)
  resolves their Debug vtables through method shapes, table order,
  static headers and RELATIVE entries. Each of the six complete
  comparisons fails with every other table.
* All three comparison labels and their [relative table](linked-jump.bin)
  link beside the independent length table. The Option formatter uses
  the retained PadAdapter methods, the aligned Some and None constants
  and two unique punctuation sequences. The earlier URL formatter
  witnesses distinguish usize and u64 slots for a shared Display body.
  No target instruction operand supplies a relocation.
* The prior LowerHex label for 0x16887a0 came from an unlinked shape.
  Core usize UpperHex reproduces the entire FDE. The same-shape
  LowerHex trial fails with the lowercase digits. Other aliases
  remain possible. Debug and Display for Arguments have identical
  linked bytes. Archive order around the f64 formatter supports their
  assignment. The 0x1687260 forwarding method also has a raw-equal
  write_str alias. These are byte comparisons with placement evidence,
  without a claim of unique source names or a whole-node match.
* The [raw report](linked-comparison.json) retains 52 failed field
  shifts or byte mutations, 98 alternate bindings, the lowercase
  trial and three table-entry controls. Adjacent cold sections
  are packed in order and aligned groups use Rust LLD. Neither
  probe nor node executables were run.

## Offline replay

Use Rust 1.95.0 with its x86-64 Linux sysroot and LLD, GNU as and
ar, Python and pyelftools 0.33. Cache the locked crates first.
This [lock](probe/Cargo.lock) was resolved by copying the
[file-operation harness lock](../RE-002-node115-std-files-link/probe/Cargo.lock)
and running `cargo +1.95.0 metadata --offline --format-version=1
--manifest-path "$p/probe/Cargo.toml"`.
Rust retains its [upstream notices](../RE-002-node115-std-census/rust-COPYRIGHT)
and [MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).
The [Rayon](../RE-002-node115-rayon-link/README.md) and
[Tokio](../RE-002-node115-tokio-runtime-link/README.md) source
pins, notices and build logs apply to shared inputs. The
[two offline replays](offline.log) use separate target directories.

```sh
p=research/work-items/RE-002-node115-std-assert-link
base=research/work-items/RE-002-node115-tokio-runtime-link
rayon=research/work-items/RE-002-node115-rayon-link
d="$(mktemp -d)"
export CARGO_TARGET_DIR="$d/build" CARGO_BUILD_JOBS=1
cache="${CARGO_HOME:-$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f"
git show 548a6abdb8c0b6e1cdea1bd86c7c83e79198ed21:research/byte-windows.json > "$d/base.json"
git show e1cf3043beafed90ffe62bb7c58b364054d95124:research/byte-windows.json > "$d/latest.json"
bash "$base/compile.sh"
bash "$rayon/compile.sh"
bash "$p/compile.sh"
python3 -B "$p/rebuild.py" --target-dir "$CARGO_TARGET_DIR" --registry "$d/base.json" --latest "$d/latest.json" --crate "$cache/tokio-1.53.1.crate"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

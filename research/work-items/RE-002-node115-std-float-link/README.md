# RE-002 · Rust floating-point conversion and adjacent libcore methods

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [linked sections](linked-code.bin) match all 17,934 bytes in 24
complete FDEs. The source objects agreed at 16,837 positions before
linkage. Twenty prior rows advance to exact, including
`node115-libcore-parent` at 0x167d950. Four new rows add 85 bytes to
the denominator. They are slice_error_fail at 0x16806c0, multiplication
overflow at 0x1681dc0, left shift overflow at 0x1681e00 and async
resumption after completion at 0x1681e60.

The [aligned image](linked-text.bin) covers all 184 complete FDEs from
0x167bb81 up to 0x168be60 exclusive. It includes 1,376 bytes of linker
padding and totals 66,271 bytes. Each of the 160 previous matches is
checked from an independent source image. The verifier checks previous
[assertion](../RE-002-node115-std-assert-link/README.md) and
[formatter](../RE-002-node115-std-formatters-link/README.md) runs and
gives them no additional credit.

## Findings and controls

* The [build probe](probe/src/main.rs) retains float and Duration
  formatting. Its linked methods include Grisu exact and shortest,
  Dragon exact, and the decimal helper for Duration. The exported
  1,296-byte CACHED_POW10 table matches a single aligned read-only
  interval with one GOT slot. Direct references to this data fail in
  both Grisu methods. The decimal sign, special values, punctuation,
  exponent markers and UTF-8 lengths are located as consecutive runs.
* One candidate for the 64 ASCII zero bytes overlaps the assertion
  ending in `digits < 40`. Placing the zero run between that full
  assertion and the following `[...]` reproduces both displacements
  in Formatter::write_formatted_parts. The overlapping placement fails.
* The [verifier](rebuild.py) independently checks 38 source locations,
  the PadAdapter dispatch table and five [switch tables](linked-jump.bin).
  The [comparison](linked-comparison.json) records 283 failed field
  shifts, 13 alternate placements, three competing panic messages and
  59 mutated switch entries. No instruction operand values supply a
  destination. Every final comparison is unmasked.
* DebugList::entry and DebugSet::entry share code at 0x167e150.
  The mutable and immutable UTF-8 conversions share code at 0x16815e0.
  Two overflow methods have matching panic_const and overflow_panic
  spellings. The report checks relocations and referenced definitions
  across those source aliases. These labels cannot establish which
  individual symbols survived the original link. No node or probe
  execution, original build graph or whole-ELF equivalence is claimed.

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
p=research/work-items/RE-002-node115-std-float-link
base=research/work-items/RE-002-node115-tokio-runtime-link
rayon=research/work-items/RE-002-node115-rayon-link
assert=research/work-items/RE-002-node115-std-assert-link
fmt=research/work-items/RE-002-node115-std-formatters-link
d="$(mktemp -d)"
export CARGO_TARGET_DIR="$d/build" CARGO_BUILD_JOBS=1
cache="${CARGO_HOME:-$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f"
git show 548a6abdb8c0b6e1cdea1bd86c7c83e79198ed21:research/byte-windows.json > "$d/base.json"
git show e1cf3043beafed90ffe62bb7c58b364054d95124:research/byte-windows.json > "$d/latest.json"
bash "$base/compile.sh"
bash "$rayon/compile.sh"
bash "$assert/compile.sh"
bash "$fmt/compile.sh"
bash "$p/compile.sh"
python3 -B "$p/rebuild.py" --target-dir "$CARGO_TARGET_DIR" --registry "$d/base.json" --latest "$d/latest.json" --crate "$cache/tokio-1.53.1.crate"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

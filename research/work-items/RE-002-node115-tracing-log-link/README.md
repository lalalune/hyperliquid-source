# RE-002 · Tracing front end and Rust helpers

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [report](linked-comparison.json) covers all 12 full .text FDEs
between 0x5cff6a0 and 0x5cfff60. Eight previously unregistered bodies
and three upgrades contribute 1,956 bytes. The 206-byte drop at
0x5cff830 was already exact. Its independent replay and 78 bytes of
linker alignment bring the [whole interval](linked-text.bin) to 2,240
bytes. None of the latter 284 bytes receives new body credit.

| Region | FDEs | Bytes including padding |
| --- | ---: | ---: |
| [Earlier codec](../RE-002-node115-tokio-codec-link/README.md) from 0x5cfeee0 | 6 | 1,984 |
| This interval from 0x5cff6a0 | 12 | 2,240 |
| [Dispatcher](../RE-002-node115-tracing-dispatch-link/README.md) to 0x5d006a0 exclusive | 13 | 1,856 |

The three contiguous source images match all 6,080 target bytes, including 217
bytes of padding. Their concatenated SHA-256 is
`6e8359f410fe444bc6639d0687176f83c683d2087253d652b1f4b482617540d3`.
The immediately adjacent TypeId functions at 0x5cfeed0 and 0x5d006a0 remain open.

## Evidence and limits

* The [source probe](probe/src/lib.rs) retains public tracing 0.1.41 entry
  points with tracing-core 0.1.34, tracing/log and log 0.4.28
  release_max_level_off. A cdylib provides the general-dynamic TLS inputs
  for the 650-byte get_default and 413-byte __is_enabled. This is a
  compatible code-generation configuration. It cannot identify the original
  Cargo graph or log settings. The unused Span wrappers receive no credit.
* The 30-byte Arc drop helper comes from a separate
  [source crate](probe/arc/src/lib.rs). The local instance alone compiled to
  27 bytes and failed the extent check. The 8-byte payload is one witness.
  Its concrete type and owning package are unknown. A prior log4rs template
  and this probe's std::io::Write::write_fmt yield the same 142-byte
  unlinked section at 0x5cff6c0. The registry identifier is preserved.
* The [verifier](rebuild.py) checks the contiguous 144-byte RELRO group
  between the codec and dispatcher. It validates every RELATIVE entry,
  including all four std::io adapter methods, and the adjoining literal
  stream. The dispatcher Location uses the source line and column from the
  archived crate and the vendor path from static .rodata. The std location
  records retain their compiler paths.
* The preceding dispatcher proof supplies the GOT and BSS witnesses.
  The verifier checks both Dispatch objects, both Subscriber methods, and
  the NoSubscriber vtable. Dynamic imports and the earlier std census
  supply the remaining external bindings. GNU as and rust-lld relax each
  TLSGD/PLT32 pair with the source CURRENT_STATE initializer uniquely
  located in .tdata and the original PT_TLS geometry. No instruction
  operands are taken from the target. All final comparisons are raw.
* Every newly credited body rejects each independent one-byte destination
  shift and each eight-byte TLS placement shift, for 73 ordinary controls
  plus two TLS controls. The prior exact body rejects five more shifts.
  The [offline log](offline.log) retains the first comparison and the
  repeat against merged PR #8266. Only three input hashes changed in the
  report. All negative hashes and linked code stayed identical.
* [Tracing](LICENSE-tracing) and
  [tracing-core](../RE-002-node115-tracing-subscriber-link/TRACING-LICENSE)
  retain their MIT licenses. Rust code retains its MIT or Apache-2.0
  terms. Neither the probe nor the captured node was executed.

## Offline reproduction

Use a cache with the locked crates, Rust 1.95.0, the Linux native build
tools for tikv-jemalloc-sys, GNU as and Python with pyelftools 0.33.
Run from the repository root after installing this packet alongside the
merged #8266 proofs.

```sh
p=research/work-items/RE-002-node115-tracing-log-link
d="$(mktemp -d)"
export CARGO_TARGET_DIR="$d/target" CARGO_BUILD_JOBS=1
cache="${CARGO_HOME:-$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f"
git show 548a6abdb8c0b6e1cdea1bd86c7c83e79198ed21:research/byte-windows.json > "$d/base.json"
bash "$p/compile.sh"
python3 -B "$p/rebuild.py" --target-dir "$CARGO_TARGET_DIR" --cache "$cache" --registry "$d/base.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

An initial unlocked selection failed because pin-project-lite 0.2.18 was
yanked. The existing sv1 lock records it. This independent regeneration
from the preserved lock reproduced the supplied Cargo.lock byte for byte.

```sh
cp -r "$p/probe" "$d/relock"
cp research/work-items/RE-002-node115-thinlto-std-vendor-census/sv1/Cargo.lock "$d/relock/Cargo.lock"
cargo +1.95.0 tree --offline --manifest-path "$d/relock/Cargo.toml"
cmp "$d/relock/Cargo.lock" "$p/probe/Cargo.lock"
```

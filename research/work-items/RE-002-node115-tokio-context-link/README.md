# RE-002 · Tokio context and parker TLS

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Fifteen complete FDEs match [2,678 linked bytes](linked-code.bin)
without masks. Ten are upgrades. The five newly registered starts are
0x5cf1960, 0x5cf19c0, 0x5cf1d10, 0x5cf32b0 and 0x5cfd6a0. The previous
[Tokio runtime proof](../RE-002-node115-tokio-runtime-link/README.md)
left the 538-byte block_on function at 0x5cfd6a0 unresolved. Its new
placement joins the adjacent verified intervals.

| Interval, stop exclusive | FDEs | Bytes including padding |
| --- | ---: | ---: |
| 0x5cfc6f0 to 0x5cfd6a0 | 16 | 4,016 |
| 0x5cfd6a0 to 0x5cfd8c0 | 1 | 544 |
| 0x5cfd8c0 to 0x5cfdd00 | 4 | 1,088 |

The [joined image](linked-text.bin) reproduces 5,648 bytes including
170 bytes of alignment. Its SHA-256 is
`a1ecde54e3582122dbdf0bae6a9976f4e044656ad8108be86ab537ebedf2ea35`.
Only the middle FDE is newly credited inside this interval.

## Independent inputs

* [The verifier](rebuild.py) checks both locks against the same public
  packages and requires identical probe Rust source. The first release
  build supplies the runtime helpers, including the 528-byte future at
  0x5ce95c0. Its RestoreOnPending and ResetGuard drop functions used
  general-dynamic TLS and did not match. Setting one codegen unit for
  Tokio in a second release build emits initial-exec TLS for these
  guards. Their names and shared context initializer are compared
  across builds. This is a compatible placement across two builds.
  A single historical profile has yet to be established. The
  [upstream Tokio license](../RE-002-node115-tokio-runtime-link/TOKIO-LICENSE)
  and Rust's original MIT or Apache-2.0 terms apply.
* The 80-byte CONTEXT initializer occurs once at .tdata offset 80.
  PT_TLS has memory size 4,480 and 16-byte alignment. The resulting
  thread-pointer displacement is −4,400. The
  [native TLS proof](../RE-002-node115-rocksdb-snappy-text-tail/README.md)
  places the first of 11 RocksDB .tbss sections at displacement −1,032.
  Placing Tokio's 16-byte, eight-aligned CURRENT_PARKER immediately
  before that group gives −1,048. This adjacency hypothesis passes the
  four local-exec references and all other fields in block_on. The
  alternate native start of −1,040 gives −1,056 and fails.
* GNU as and rust-lld consume the original GOTTPOFF loads and TPOFF32
  fields at the derived segment geometry. The verifier checks the
  output segment and signed displacement for every field. It shifts
  CONTEXT eight bytes later and CURRENT_PARKER eight bytes earlier
  for separate controls. The [report](linked-comparison.json) preserves
  all 20 individual TLS controls and 79 ordinary destination shifts.
  Applying the alternative native start to the whole method fails,
  as does substituting the second current.rs Location in Handle::current.
* Text helpers use complete FDE bounds, source symbols, GOT and static
  records. The worker-run witness omits the listed source relocation
  positions only to locate its unique GOT-addressed candidate. It
  receives no matching credit here. No target instruction operand
  supplies a linkage value. The two equal 83-byte FnOnce instantiations
  are distinct FDEs. Their concrete types are unknown.
* The earlier Defer::defer and Readiness::poll gaps at 0x5cfc310
  and 0x5cfe520 remain open. No runtime behavior or whole-module
  equivalence is claimed.

## Offline replay

Use Rust 1.95.0, the locked crates, native tikv-jemalloc-sys build tools,
GNU as and Python with pyelftools 0.33. Run from the repository root
with the earlier runtime proof installed. Neither executable was run.
The [offline log](offline.log) retains the original TLS survey,
alternative build and independent repeat.

```sh
p=research/work-items/RE-002-node115-tokio-context-link
base=research/work-items/RE-002-node115-tokio-runtime-link
d="$(mktemp -d)"
export CARGO_TARGET_DIR="$d/target" CARGO_BUILD_JOBS=1
cache="${CARGO_HOME:-$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f"
git show 548a6abdb8c0b6e1cdea1bd86c7c83e79198ed21:research/byte-windows.json > "$d/base.json"
bash "$base/compile.sh"
bash "$p/compile.sh"
python3 -B "$p/rebuild.py" --target-dir "$CARGO_TARGET_DIR" --registry "$d/base.json" --crate "$cache/tokio-1.53.1.crate"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

To regenerate this second probe's lock from the first one, run the
following commands in the same shell.

```sh
cp -r "$p/probe" "$d/relock"
cp "$base/probe/Cargo.lock" "$d/relock/Cargo.lock"
cargo +1.95.0 tree --offline --manifest-path "$d/relock/Cargo.toml"
cmp "$d/relock/Cargo.lock" "$p/probe/Cargo.lock"
```

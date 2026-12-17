# RE-002 · OpenSSL certificate discovery, once_cell and Rust filesystem helpers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

[The body image](linked-code.bin) covers 13 exact complete FDEs and
5,943 bytes. Eight prior rows upgrade their unlinked sections. Five new
rows add 3,040 bytes to the denominator. All 5,472 raw bytes matching
before linkage remain separately accounted for. The [report](linked-comparison.json)
keeps three previously exact checks outside the image, including the
206-byte drop at 0x5baeb70. No target instruction operand supplies a
source field.

| Source | Upgrades | Added rows | Matching bytes |
| --- | ---: | ---: | ---: |
| once_cell 1.21.4 | 2 | 0 | 929 |
| OpenSSL NulError Debug adapter | 0 | 1 | 514 |
| openssl-probe 0.1.5 and associated Rust glue | 1 | 4 | 2,639 |
| Rust 1.95.0 exit, filesystem and debug-path helpers | 5 | 0 | 1,861 |

[Two linked runs](linked-text.bin) include the previous
[connector](../RE-002-node115-openssl-connector-link/README.md)
sections and 336 linker bytes. Earlier methods and alignment receive
no further body credit.

| First | Stop, exclusive | FDEs | Bytes | Padding |
| --- | --- | ---: | ---: | ---: |
| 0x5baaef0 | 0x5bac890 | 24 | 6,560 | 198 |
| 0x5bad960 | 0x5baecd0 | 17 | 4,976 | 138 |

## Independent placement

* The RELATIVE table immediately before the Rust set_var panic
  location holds all sixteen certificate paths in the
  [0.1.5 build](probe/src/bin/certprobe5.rs), including the Android
  and Haiku entries on this Linux target. The
  [0.1.6 control](control/src/bin/certprobe.rs) has fourteen entries,
  a 277-byte initializer instead of 369, and four differences outside
  relocation fields in the 2,081-byte probe. The source string order
  distinguishes short directory and filename substrings.
* A single codegen unit for openssl 0.10.73 recovers the 514-byte Debug
  adapter identified by the NulError vtable in the connector packet.
  The adjacent u8 formatter has the same unlinked bytes in both builds.
  Its other placement near p256 fails. The two 284-byte initializer
  closures remain open after the [earlier compile trials](variants.log).
  The connector's UpperHex alias ambiguity also remains open.
* A bounded .rodata.cst8 search between independently identified Tokio
  and certificate words selects one little-endian integer one. All four
  other aligned candidates in the wider region fail. The once_cell
  assertion uses the [timer witness](../RE-002-node115-tokio-timer-link/README.md).
  Its [four-way jump table](jump-table.bin) precedes the OpenSSL strings.
  Rust LLD relaxes a TLSGD pair using CURRENT at offset 3416, fixed by
  the [worker proof](../RE-002-node115-tokio-worker-link/README.md).
  The adjacent thread ID offset fails.
* In a 256-byte range before GLOBAL_PANIC_COUNT, one of 64 aligned lock
  placements links the complete backtrace lock FDE. This agrees with
  [the earlier disjoint uses](../RE-002-node115-sysroot-shared-bindings-link/README.md).
  The pinned libstd archive and a separate Tokio ThinLTO object agree on
  five consecutive BSS sections. EXITING_THREAD_ID immediately precedes
  the lock. STATX_SAVED_STATE, URANDOM_READY and DEBUG_PATH_EXISTS follow
  it. The exit, statx and debug-path FDEs all reproduce from this layout,
  while moving any of their three globals fails. No credit is taken
  for getrandom or the unverified contents of the original BSS.
* [The verifier](rebuild.py) checks 146 ordinary destination shifts
  on new matches, another 19 on earlier exact bodies, the TLS alternate,
  four changed switch cases and the recorded helper swaps. The
  [offline build and comparison log](offline.log) abbreviates local paths.
  The probes and node were never executed.

## Reproduction

Run from the checkout with the locked crates cached, Rust 1.95.0,
GNU ar, GNU as, rust-lld and Python with pyelftools 0.33. Use the
signed Arch 3.6.5-1 headers and libraries extracted as in the
[connector instructions](../RE-002-node115-openssl-connector-link/README.md).
The connector and this pair of probes share one clean Cargo target.

```sh
p=research/work-items/RE-002-node115-openssl-probe-link
conn=research/work-items/RE-002-node115-openssl-connector-link
base=research/work-items/RE-002-node115-tokio-runtime-link
d="$(mktemp -d)"
: "${OPENSSL_DIR:?set the extracted OpenSSL prefix}"
export OPENSSL_DIR CARGO_BUILD_JOBS=1
cache="${CARGO_HOME:-$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f"
git show 548a6abdb8c0b6e1cdea1bd86c7c83e79198ed21:research/byte-windows.json > "$d/base.json"
git show 6919e9454b898fd8e116fda18a749b37eb2a0895:research/byte-windows.json > "$d/latest.json"
CARGO_TARGET_DIR="$d/runtime" bash "$base/compile.sh"
CARGO_TARGET_DIR="$d/openssl" bash "$conn/compile.sh"
CARGO_TARGET_DIR="$d/openssl" bash "$p/compile.sh"
python3 -B "$p/rebuild.py" --target-dir "$d/runtime" --ssl-dir "$d/openssl" --registry "$d/base.json" --latest "$d/latest.json" --crate "$cache/tokio-1.53.1.crate"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Both openssl-probe releases retain their [MIT](LICENSE-MIT) or
[Apache-2.0](LICENSE-APACHE) terms. Rust, openssl, openssl-sys and
once_cell retain the terms in the linked prerequisite packets.
The [probe lock](probe/Cargo.lock) and [control lock](control/Cargo.lock)
describe reproducible experiments. Original Cargo provenance,
other functions, shared library contents and whole-ELF equality
remain open.

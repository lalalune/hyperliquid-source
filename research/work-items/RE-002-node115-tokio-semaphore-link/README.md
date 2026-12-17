# RE-002 · Tokio semaphore, sleep, TCP shutdown and task metrics

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF comparison only. No probe or captured binary was executed.

## Result

The [new code image](linked-code.bin) covers 22 disjoint FDEs.
6,024 of 6,672 bytes match before placement. All 6,672 match without
masks after placement. Thirteen upgrades retain the compiler digests
for 5,135 bytes. Nine new intervals add 1,537 bytes. The [offline log](offline.log)
lists each exclusive interval, both replay digests and all negative
control counts. The [comparison](linked-comparison.json) includes
every input section, linkage field, source offset and FDE location.

| Method | Address | Bytes |
| --- | --- | ---: |
| TcpStream poll_shutdown | 0x5ce0b30 | 83 |
| Semaphore add_permits_locked | 0x5ce5310 | 988 |
| Acquire poll | 0x5ce6940 | 1,185 |
| Sleep reset | 0x5cf1fc0 | 386 |
| sleep | 0x5cf2150 | 409 |
| block_in_place scoped context | 0x5cfa9d0 | 445 |
| tokio_metrics RawMetrics metrics | 0x5cfebc0 | 728 |

The [contiguous run](linked-text.bin) reproduces all 143,232 bytes
from 0x5cdbf20 to 0x5cfeea0 exclusive. The run includes these 22 FDEs
and 402 earlier complete FDEs, totaling 140,078 function bytes. rust-lld
produces 3,154 bytes of alignment padding. The [independent check](verify.py)
compares all 424 starts, ends and .eh_frame offsets against GNU readelf,
checks every earlier source slice and verifies each padding byte.
This overlapping run adds no further method credit. Its bounds describe
one code interval. Other Tokio instantiations, complete dependency
versions and whole executable equivalence remain unresolved.

## Reconstruction

* The [TCP probe](probe/src/main.rs) exposes methods that were absent
  from the earlier driver objects. The direct shutdown_std section was
  80 bytes. Retaining AsyncWrite::poll_shutdown emits the matching
  83-byte implementation. Scheduler and signal probe anchors identify
  repeated wake-list Locations and the Handle cleanup. The Id literal
  occurs immediately after the blocking-task diagnostic. Two unique
  16-byte IDs match aligned merged constants used by both JoinError
  implementations.
* The Acquire caller at 0x5ce6940 has a paired TLSGD and PLT32 sequence.
  GNU as and rust-lld consume that pair against the earlier 80-byte
  context image at offset 80 in the TLS segment. Moving the context
  by eight bytes changes the full comparison. The earlier readiness
  proof used an outgoing Acquire call for its other predictions.
  Here that resolver is skipped. Three disjoint callers, two wheel
  methods and a distinct formatter account for five of six assertion
  slots. The remaining slot 0x64ecc18 is tested against all five
  alternatives without using Acquire's own field.
* Two adjacent string-error tables fix the one- and three-byte
  callbacks. Both the raw table contents and their RELATIVE pointers
  must match the compiler sections. The earlier tokio-util codec
  places the shared sysroot Custom error destructor.
* The [task metrics probe](metrics/src/main.rs) retains cumulative
  and interval sampling. With the default rt feature, the
  [tokio-metrics 0.4.9 source](https://crates.io/crates/tokio-metrics/0.4.9)
  emits an unrelocated 728-byte RawMetrics::metrics body. Its SHA-256 is
  `31487c90f3ebd1ddbe6a2e9b22c88e60d5cd2ccf310f730f243ba0e1b7964cb0`.
  In a separate trial with default features disabled it emitted
  734 bytes. A 0.3.1 cumulative-only probe with default features
  disabled emitted 724 bytes. This establishes a reproducing source
  candidate. It leaves open other versions producing identical code.

All 189 individual field shifts (193 changed bytes), 46 alternate
placements (134 changed bytes), the displaced TLS pair and 6,672
one-bit corruptions failed equality.

## Offline replay

Use the [readiness prerequisites](../RE-002-node115-tokio-readiness-link/README.md#offline-replay),
including their earlier probes, variables and licensing references.
Use both [locked TCP](probe/Cargo.lock) and [metrics](metrics/Cargo.lock)
dependency graphs. The MIT-licensed tokio-metrics source and other
dependencies stay in the Cargo cache under upstream terms. Both builds
use the same target directory per independent root. If separate caches
are used, set CARGO_HOME for each invocation. Run from the repository
root with GNU readelf, as, Rust 1.95.0, Python 3.14, pyelftools 0.33
and Capstone 5.0.7.

```sh
p=research/work-items/RE-002-node115-tokio-semaphore-link
for m in probe metrics; do
  CARGO_BUILD_JOBS=1 RUSTFLAGS=-Csave-temps cargo +1.95.0 build --manifest-path "$p/$m/Cargo.toml" --release --offline --locked --target x86_64-unknown-linux-gnu
done
python3 -B "$p/rebuild.py" --target-dir "$CARGO_TARGET_DIR" --registry "$d/base.json" --latest "$d/latest.json" --snapshot "$d/snapshot.json" --crate "$cache/tokio-1.53.1.crate" --signal "$cache/signal-hook-registry-1.4.8.crate" --early "$cache/signal-hook-registry-1.4.2.crate" --current "$d/current.json" --socket "$cache/socket2-0.6.5.crate" --mio "$cache/mio-1.2.5.crate"
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

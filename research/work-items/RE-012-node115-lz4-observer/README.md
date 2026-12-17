# RE-012 | What does the LZ4 timing registry store on a miss?

Network transport, Linux x86-64 node #115 only. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` plus the
[recorded files](MANIFEST.sha256). The captured ELF was read statically.
This continues the [codec timing trace](../RE-012-node115-lz4-timing/README.md)
and the [IP observer constructor](../RE-012-node115-pool-constructor/README.md).

## Observed path

The read call at `0x2b79c3b` and the write calls at `0x5ab5f70` and
`0x2b7a696` enter `0x47855c0`. The three counter increments precede
the sample draw through `0x64e1028`. Only a hit reaches the lazy
registry at `0x64fdc70`. After locking, the loads at `0x4785625` and
`0x478562a` take the direction and port from +26 and +24 of the counter.
The probe compares direction before port. On a hit it bypasses naming,
configuration and table growth. The hash function at `0x4767440` also
serves both growth loops.

* On a miss, the port formatter receives the address of the counter's
  own port at `0x4785747`. The selector uses 0.05 for ports 4002 and
  4004 and 0.001 otherwise. The constructor receives mode one. The
  stores starting at `0x47857ac` set the sampling byte before writing
  the optional 0.5. IP admission uses the reverse order at `0x47712f4`.
* At `0x47857f9` the caller copies 608 bytes from stack +0x290 to
  +0x2c. The insertion at `0x4785858` writes the key at bucket offsets
  0 and 2. A 612-byte copy starts at bucket +4 and includes the
  observer at +8. The stride is 616. The hit and miss paths converge
  at `0x47858ab`. Both pass count one, elapsed seconds and the Location
  at `0x64976d0` to `0x1547530` while holding the lock.
* At `0x47859a0` the call through `0x64eb140` reaches `0x47649a0`.
  On a failed resize the callback `0x47634d0` skips eight bytes before
  tail-calling `0x47637b0`. This releases the label, ring and interval
  vector at +0x28, +0x40 and +0x60 and the two optional line streams
  at +0x98 and +0x148 relative to the observer. The target's callback
  is nine bytes. Its Rust counterpart inlines the release in 144 bytes.
  [Replay](proof.py) checks all five shifted offsets, both stream
  releases and the unwind edge and keeps the size mismatch.

## Reconstruction and limits

[Compression::record](../../../src/net-utils/src/tcp/asynchronous.rs)
now lends the counter to the [timing registry](../../../src/net-utils/src/tcp/lz4_stats.rs).
It stores the [observer](../../../src/net-utils/src/ip_semaphore/observer.rs)
also reached by [IP admission](../../../src/net-utils/src/ip_semaphore.rs).
Names and field types are inferred. The weighted totals, newest 2,000
daily samples, first 2,000 interval samples and maximum occupy the
observed fields. The strict interval rollover caches the two counts
and updates the report time at +0x250. Crossing midnight clears daily
state while retaining the pending interval. Synthetic tests compare the
totals and completed counts to the independent
[Foundation aggregation](../../../src/node115-base/src/bucket_guard/observer.rs),
including saturation, invalid products and an exact 30-second boundary.

Only the in-memory path with both optional streams absent is implemented.
No node configuration is loaded. The snapshot applies the caller-supplied
configuration factor. The target applies it in the constructor. The
thresholds have no observed effect on these counts. Full observer reports,
optional stream setup, alert behavior and RNG state remain open.

| Complete FDE | Build | Raw equal | Equal outside fields | Fields | Unmasked LSDA |
| --- | --- | ---: | ---: | ---: | ---: |
| Update `0x47855c0` | Focused | 914 / 1098 | 914 / 914 | 46 | 64 / 64 |
| Growth `0x47649a0` | Integrated | 2735 / 2811 | 2731 / 2731 | 20 | 52 / 52 |

The [build](build.py) reads the production counter and two methods,
the complete timing source, the observer and the shared draw. The
[focused root](lz4.rs) compiles the shared calls in a separate PIC
library. A path remap reproduces `net_utils/src/tcp/lz4_stats.rs`
line 68 column 18. Its growth helper measures 2865 bytes. The locked
stream build emits three direct calls in the update and measures 1095
bytes. It reproduces growth and both growth cleanup guards. Neither
build reproduces the whole call graph.

[Raw compiler output](rebuilt.hex) is indexed in bytes after hex
decoding. [Records](records.json) retain native and compiler hashes,
source offsets, references, displacements, protected ranges and negative
results. Only four-byte PC32, PLT32 and GOTPCREL operands in the two
roots are masked. The replay resolves all 66, including the two trailing
immediates, and rejects individual operand redirects and all 3645
unmasked single-byte mutations. The complete exception tables match
without masking. Reversing only the key comparisons leaves 14 differences
outside the mask. Installing the secondary setting first leaves 31.
Both controls have the correct length. Supporting comparisons receive
no new credit. Linkage, other helpers, data outside the bound inputs
and overall module identity remain open.

## Reproduction

Use Bash on Linux x86-64, rustc 1.95.0 and locally cached dependencies.
GNU objdump 2.47 was used with `-d -Mintel --no-show-raw-insn` over the
FDEs above. The comparison binaries are never run. The elapsed example
uses reconstructed Rust, Tokio duplex memory buffers and supplied draws.

```bash
set -eu
mkdir -p work
d=$(mktemp -d "$PWD/work/lz4-observer.XXXXXX")
p=research/work-items/RE-012-node115-lz4-observer
s=research/work-items/RE-012-node115-lz4-timing
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=1 CARGO_TARGET_DIR="$d/tests"
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
cargo +1.95.0 run --offline --locked --manifest-path "$s/Cargo.toml" \
    --example elapsed > "$d/elapsed.out"
for pass in a b; do
    RUSTFLAGS=-Csave-temps CARGO_TARGET_DIR="$d/prod-$pass" cargo +1.95.0 build \
        --offline --locked --release --manifest-path "$s/Cargo.toml" \
        --message-format=json > "$d/$pass.json"
    python3 -B "$p/build.py" "$d/$pass.json" "$d/exact-$pass"
    for control in port threshold; do
        python3 -B "$p/build.py" "$d/$pass.json" "$d/$control-$pass" --control "$control"
    done
    python3 -B "$p/proof.py" "$d/exact-$pass" "$d/port-$pass" \
        "$d/threshold-$pass" "$d/prod-$pass" "$d/elapsed.out"
done
for opts in '' '--features tokio-permits' '--features tcp-reports' '--all-features' '--release --all-features'; do
    cargo +1.95.0 test --manifest-path src/net-utils/Cargo.toml --offline --locked $opts
done
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
```

For the earlier compact timing comparison only, restore
[async-before](async-before.txt) and [timing-before](timing-before.txt)
in a separate copy as `src/net-utils/src/tcp/asynchronous.rs` and
`src/net-utils/src/tcp/asynchronous/timing.rs`. Restore
[ip-before](ip-before.txt), [observer-before](observer-before.txt)
and [elapsed-before](elapsed-before.txt) as `src/net-utils/src/ip_semaphore.rs`,
`src/net-utils/src/ip_semaphore/observer.rs` and the timing packet's
`examples/elapsed.rs`. Earlier manifests retain their original source
hashes against these snapshots.

## Evidence

- Change types: non-ui
- Test results: The two locked comparisons and five Rust test configurations above passed. See the [offline log](validation.txt) for repository checks, the initial clock fixture failure and the earlier full-suite failure.
- Proof of change: The previous 837-byte update and 1614-byte growth function are preserved in the [first replay](../RE-012-node115-lz4-timing/records.json). The [new replay](records.json) verifies both complete extents in their respective builds.
- Runtime logs: [Synthetic codec exercise and static checks](validation.txt) cover seven draws, all 79 configuration factors, the full u16 port range and independent IP pool reconstruction. No captured executable, external peer or chain action was used.

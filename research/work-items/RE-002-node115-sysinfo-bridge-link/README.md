# RE-002 · Rayon bridge, Linux user enumeration and Crossbeam

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [linked sections](linked-code.bin) match all 10,543 bytes
in 24 complete FDEs. Before linkage 9,805 bytes matched. Eighteen
upgrades preserve earlier IDs, hashes and extents. The six new
foundation windows cover 1,166 bytes, including four rust-core
functions, one rust-alloc function and one vendored-crates method.
Three previously covered FDEs are excluded.

All 27 FDEs in 0x5cc7520..0x5cca3c0 extend the [worker pool
image](../RE-002-node115-sysinfo-pool-link/README.md).
The [aligned text](linked-text.bin) now reproduces 121,248 consecutive
bytes from 0x5caca20 through 0x5cca3c0 exclusive. These include 217
FDEs and 1,736 bytes of padding. Prior coverage and padding do not
earn additional credit.

## Compiler and placement evidence

The [verifier](rebuild.py) checks the new locked sysinfo 0.29.11
build alongside both earlier worker builds. Upstream source retains
the [sysinfo MIT license](../RE-002-node115-sysinfo-start-link/sysinfo-LICENSE)
and the Rayon, Crossbeam and once_cell MIT or Apache 2.0 terms.
The [Rayon](../RE-002-node115-rayon-link/README.md),
[Crossbeam](../RE-002-node115-crossbeam-epoch-link/README.md)
and [once_cell](../RE-002-node115-openssl-probe-link/README.md)
proofs supply independent placements and archive evidence.

* The preceding worker proof fixes the enumerate, job, slice, string
  and user coordinates. Immediately after the slice coordinate, the
  40-byte once_cell table contains two relative references, to the
  measured closure and vtable shim. The following source coordinate
  agrees with once_cell 1.21.4 at line 1321 and column 25. Version
  1.20.2 gives line 1311. The already verified initializer section
  selects a unique GOT slot.
* Three disjoint Rayon methods give 29,711 independent SHA-256
  trials for the collector and handle. The verifier checks their
  hashes and the separate winning entries before using these
  placements. Rust LLD regenerates three distinct compiler loads
  at four offsets under the original TLS geometry. The 32-byte
  no-op table points to a previously verified Crossbeam function.
* The earlier drift candidate at 0x5cc8b40 had six fields placed and
  matched 252 of 258 bytes. Its original image and 18 changes from
  the raw section are verified separately. The new build links all
  eight fields independently, including the sort helper and cleanup.
* The [comparison](linked-comparison.json) records 238 rejected
  shifts in newly matched functions, five shifts and two first-byte
  mutations in prior matches, and 1,271 failed alternatives.
  Every final comparison includes the entire FDE. No measured
  operand supplies a field. The node and probe were never run.

Generic type identities, exact package provenance for the original
build, other functions and whole-ELF equality remain open.

## Offline reproduction

Complete the [worker builds](../RE-002-node115-sysinfo-pool-link/README.md#offline-reproduction)
first and retain the same target directory, registry snapshots and
archive cache. This packet's [lock](probe/Cargo.lock) starts from
the worker epoch20 lock. To reproduce the lock in a scratch copy of
this probe, copy that lock into the probe directory and run
`cargo +1.95.0 metadata --offline --format-version=1 --filter-platform x86_64-unknown-linux-gnu`
there. The manifest names the probe systembridge and pins once_cell
1.21.4. The archive hash is checked on replay.

```sh
p=research/work-items/RE-002-node115-sysinfo-bridge-link
bash "$p/compile.sh"
python3 -B "$p/rebuild.py" --target-dir "$CARGO_TARGET_DIR" --registry "$d/base.json" --latest "$d/latest.json" --snapshot "$d/snapshot.json" --crate "$cache/tokio-1.53.1.crate"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [log](offline.log) records both builds and independent replays,
replacing the local probe path with `(probe)`. Replay uses Rust
1.95.0, its Linux x86-64 sysroot and LLD, GNU as, Python 3.14 and
pyelftools 0.33.

## Integration check

The Wave 12 collections verifier rejected 0x5cc8b40..0x5cc8c42 as an
overlap after the new full comparison replaced the partial driftsort
placement. Its scan saw the older partial report and original archived
input as foreign because it only followed one prior candidate. The
shared placement check now follows earlier placements with the same
ID, bounds and target digest. Each report still requires its pinned
file digest and the matching source hash. The regression test changes
the identity, both bounds and the digest separately. Foreign packets
remain occupied.

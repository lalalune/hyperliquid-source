# RE-002 · Rayon jobs and join closures in sysinfo

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

All 16 [linked sections](linked-code.bin) from 0x5cca3c0 through
0x5ccc1f0 exclusive match in full, including six StackJob callbacks
previously held out of the [worker proof](../RE-002-node115-sysinfo-pool-link/README.md).
The 7,579 matching bytes include the 305-byte latch upgrade and
7,274 new bytes in eight foundation / vendored-crates and seven
foundation / rust-core windows. Initially 6,801 bytes matched.

The [aligned image](linked-text.bin) extends the bridge run to
0x5ccc1f0. From 0x5caca20 it covers all 128,976 bytes across 233
FDEs with 1,885 bytes of included padding. Neither prior matches
nor alignment receive extra credit.

## Why the earlier callbacks differed

The [new probe](probe/src/lib.rs) builds a cdylib to obtain the
dynamic TLS models of the underlying source. Its registry package
list and all checksums match the
[bridge executable probe](../RE-002-node115-sysinfo-bridge-link/README.md).
The archive and license evidence for sysinfo, Rayon, once_cell and
Crossbeam stays in those prerequisite packets. The comparison
does not establish that the original project used a cdylib.

* The earlier executable probe generated seven different lengths.
  Its sole equal-length join closure had 141 different bytes outside
  compiler fields. The [report](linked-comparison.json) preserves
  these negative results and the original section hashes.
* The cdylib output gives all six callback lengths. Each role
  agrees with the prior independently predicted placement based
  on disjoint compiler fragments. Exact section extents and the
  adjacent helpers determine placement before linkage.
* The [replay](rebuild.py) verifies the independent Rayon TLS
  measurements, then gives Rust LLD the eight complete compiler
  sections, their TLSGD and TLSLD pairs and 16 DTPOFF32 fields.
  It uses the original PT_TLS geometry. The linker-generated code
  outside these fields and instruction pairs must stay unchanged.
  Moving the worker state eight bytes invalidates four methods.
  Moving the local panic counter eight bytes invalidates all eight.
* A PoisonError vtable lies between source coordinates from
  registry.rs and plumbing/mod.rs. The guard destructor, formatter,
  size, alignment and all relative destinations compare in full.
  The verifier rejects 188 shifted non-TLS fields and 557 other
  placement alternatives in addition to the 12 TLS controls.

No measured instruction operand supplies a linked value.
All final comparisons use complete unmasked FDEs. The probes and
node were never executed. Generic type identities, other functions,
data and whole-ELF identity remain open.

## Offline reproduction

Complete the [bridge build](../RE-002-node115-sysinfo-bridge-link/README.md#offline-reproduction)
first and retain its environment, target directory, registry
snapshots and archive cache. The included lock can be reconstructed
in a scratch copy of the new probe by copying in the bridge lock
and running `cargo +1.95.0 metadata --offline --format-version=1 --filter-platform x86_64-unknown-linux-gnu`.
Only the local probe name changes in Cargo.lock.

```sh
p=research/work-items/RE-002-node115-sysinfo-jobs-link
bash "$p/compile.sh"
python3 -B "$p/rebuild.py" --target-dir "$CARGO_TARGET_DIR" --registry "$d/base.json" --latest "$d/latest.json" --snapshot "$d/snapshot.json" --crate "$cache/tokio-1.53.1.crate"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records two independent builds and
replays with the local probe directory replaced by `(probe)`.
Replay uses Rust 1.95.0 and its Linux x86-64 sysroot and LLD,
GNU as, Python 3.14 and pyelftools 0.33.

## Registry size and restoration

After integrating #8411, the 89 new or upgraded function records would
put research/byte-windows.json at 104,889,420 bytes. This exceeds
[GitHub's 100 MiB limit](https://docs.github.com/en/repositories/working-with-files/managing-large-files/about-large-files-on-github).
The same sysinfo run previously stored identical metadata twice for
102 records. Use the existing Wave 20 prior-candidate representation
for those 102 records only. The ID, label, component, dependency, target,
start, end and target body digest are shared with the outer record.
Keep the previous source, relocation map, evidence and boundary details
inline. The nested driftsort case keeps its full chain.

Reinstating the eight shared fields recovers each prior record exactly.
The compact file is 104,852,858 bytes. This change leaves every previously
credited interval, byte, source digest and imported evidence file intact.

# RE-002 · sysinfo worker pool and stable sort

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [linked sections](linked-code.bin) reproduce 11,895 bytes in
26 complete FDEs. Before linkage 11,159 bytes matched. Sixteen
upgrades preserve existing IDs, lengths and raw section hashes.
Ten new foundation windows add 3,856 bytes, including two
vendored-crates join closures and eight rust-core drop functions.
Two additional prior matches remain excluded.

All 28 FDEs from 0x5cc3500 to 0x5cc65b0 fill the gap in the preceding
[hashbrown image](../RE-002-node115-sysinfo-hashbrown-link/README.md).
The resulting [aligned text](linked-text.bin) matches continuously
from 0x5caca20 to 0x5cc7520, end exclusive. There are 109,312 bytes
in 190 FDEs and 1,545 bytes of included padding. No extra credit
is assigned for prior matches or alignment.

## Source and placement

The [verifier](rebuild.py) compares three public stacks using one
[sysinfo 0.29.11 probe](probe/src/main.rs). Sysinfo retains its
[MIT notice](../RE-002-node115-sysinfo-start-link/sysinfo-LICENSE).
The [Rayon packet](../RE-002-node115-rayon-link/README.md) preserves
the MIT and Apache 2.0 notices, checks the source archives and
supplies an independent replay of the worker TLS layout.

* The earlier CPU probe's rayon-core 1.13.0 stack gave 386- and
  402-byte cold workers. The 1.12.1 stack produced 457- and
  441-byte sections, matching both older census digests. The
  [initial lock](probe/Cargo.lock) and [second lock](epoch20/probe/Cargo.lock)
  share rayon 1.10.0 and crossbeam-deque 0.8.5. Ten worker and
  callback sections are identical across the two builds. Three
  disjoint internal.rs coordinates favor crossbeam-epoch 0.9.20
  over 0.9.18. Exact package identity remains open.
* The sysinfo and Crossbeam locations follow the empty-group table
  in the previous proof. The slice-index pair lies between the
  enumerate.rs and disk.rs coordinates. The Rayon job pair lies
  between those bounds and the preceding deque group. Seven
  adjacent compiler strings follow the last hwmon path.
* Replaying 203 disjoint TLS trials and the worker layout fixes
  the panic count, lock latch and worker state. GNU as and Rust LLD
  independently regenerate the GOTTPOFF instructions at four
  offsets in the original PT_TLS geometry.
* The six StackJob execute bodies at 0x5ccb390 through 0x5ccbfa0
  have different lengths in the build. Their addresses serve as
  placement hypotheses only. For each callback, the verifier
  compares complete runs of at least eight bytes between compiler
  relocations across a disjoint range. Each has a unique best
  score, and all six choices are consecutive. All 30 substitute
  callback assignments fail their measured callers. None of the
  six helpers receives match credit.
* The 194-byte and 155-byte drop pairs each admit two generic type
  assignments. Both assignments regenerate equal code. The report
  preserves both pairs, offsets, lengths and IDs. Exact type
  ownership remains inferred.

The [comparison](linked-comparison.json) records 248 rejected
field shifts in the new matches, eight more in the prior matches
and 619 failed alternate placements. All final comparisons include
every byte. No measured target operand supplies a compiler field.
The node and probes were never executed. Whole-ELF correspondence
and the remaining dependency functions stay open.

## Offline reproduction

Run the [CPU packet build](../RE-002-node115-sysinfo-start-link/README.md#offline-reproduction)
first. Preserve its environment, archive cache, target directory
and three registry snapshots. The two additional locks are included.
To reconstruct them separately, copy the existing
`RE-002-node115-rust-tls-runtime-census/rt_deep_thinlto/Cargo.lock`
(SHA-256 `dc55a0958701cf94dba33955eb4fe8755043da10fdd0237b172d6347260aae4a`)
to a scratch copy of probe, run Rust 1.95.0 Cargo metadata with
`--offline --format-version=1 --filter-platform x86_64-unknown-linux-gnu`
there, then copy that lock to a scratch copy of epoch20/probe and
repeat. The two probe manifests differ only in name and epoch pin.

```sh
p=research/work-items/RE-002-node115-sysinfo-pool-link
bash "$p/compile.sh"
bash "$p/epoch20/compile.sh"
python3 -B "$p/rebuild.py" --target-dir "$CARGO_TARGET_DIR" --registry "$d/base.json" --latest "$d/latest.json" --snapshot "$d/snapshot.json" --crate "$cache/tokio-1.53.1.crate"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records both locked builds and replay
in two target directories. The local probe path is replaced by
`(probe)`. The replay uses Rust 1.95.0, its x86_64-unknown-linux-gnu
sysroot and LLD, GNU as, Python 3.14 and pyelftools 0.33.

# RE-002 · RwLock, percent decoding and RawVec

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

[Five complete bodies](linked-code.bin) match without masks, totaling
3,626 bytes. The [text image](linked-text.bin) concatenates two
separate runs, each checked in full. There are 49 bytes of linker
alignment and a previously verified 101-byte reserve method at
0x5bb6ed0. Those 150 bytes receive no new body credit.

| Start | Method | Bytes | Scope |
| --- | --- | ---: | --- |
| 0x5bb1a60 | RawRwLock::lock_shared_slow | 1,706 | Upgrade |
| 0x5bb2110 | RawRwLock::unlock_shared_slow | 806 | Upgrade |
| 0x5bb6a60 | Cow conversion from PercentDecode | 779 | Upgrade |
| 0x5bb6d70 | PercentDecode::decode_utf8 | 227 | Upgrade |
| 0x5bb6e60 | alloc RawVecInner::finish_grow | 108 | New |

The shared-lock text runs through 0x5bb2440 exclusive.
The 1,248 bytes from 0x5bb6a60 until 0x5bb6f40 immediately follow
the [parking_lot_core group](../RE-002-node115-parking-lot-link/README.md).

## Sources and placement

[The locked probe](probe/Cargo.lock) exercises parking_lot 0.12.3
and percent-encoding 2.3.1. The [verifier](rebuild.py) checks both
archive digests and the original licenses for
[parking_lot](LICENSE-MIT) and [percent-encoding](PERCENT-LICENSE-MIT),
each also under [Apache-2.0](LICENSE-APACHE). The Rust 1.95.0 sysroot
keeps its original terms. The probe reuses Tokio 1.53.1 and
parking_lot_core 0.9.12 from the earlier runtime graph. The older
parking_lot build in this packet and the 0.12.5 comparison in the
prior packet share the referenced core code and BSS layout.

The earlier percent census labels 2.3.2. In this build, 2.3.1 emits
the same unlinked function hashes. Its lib.rs lines 412, 413, 390
and 276 agree with the four consecutive vendor records and source
columns. The 2.3.2 source has no corresponding tokens at those
columns. The raw_rwlock.rs records match 0.12.3 at 707:30, 963:31
and 1145:45. The 0.12.5 source differs at those coordinates. The
verifier checks the matching tokens, columns and line digests. The
historical version graph and shared generic instantiations remain
inferred.

* The [report](linked-comparison.json) retains every field, 71
  individual destination shifts, two TLS shifts, three swaps and
  two more field shifts on the previously exact reserve helper.
  Prior FDEs require identical endpoints and target digests, and the
  upgraded records must match their original unlinked hashes.
* The shared lock uses two initial-exec ThreadData accesses.
  The 48-byte TBSS section admits 199 eight-byte-aligned starts in
  the target PT_TLS geometry. rust-lld relaxes each source access
  at every possible position in a synthetic segment of identical
  size and alignment. A separate FDE at 0x5bb2440, bracketed by
  locking methods, contains three disjoint matches at offsets
  [22,57), [874,900) and [1712,1738). Each has at least five
  neighboring bytes per side and at least 18 neighboring source
  bytes overall. All three independently select offset 3240.
  Two shorter cross-matches fail the neighbor threshold.
  The Condvar and mutex probes produce no additional hits.
  None of these three witness FDEs receives body credit.
* Only after selecting the TLS offset does the verifier apply it
  to the two lock_shared_slow accesses. Shifting each by eight
  bytes fails. A different global pointer or swapped percent
  locations also fails. Source-generated fields and displacements
  are used throughout. No instruction operand is copied from
  the node. The disjoint fragments do not establish that the
  exclusive lock, mutex or condition variable has been recreated.

## Offline replay

Use Rust 1.95.0, GNU as, rust-lld, Python with pyelftools 0.33 and
the cached locked dependencies for both probes. The [offline log](offline.log)
shows the builds and replays in separate target directories. Build
paths in the log are shortened to the repository-relative packet.
Neither the captured node nor the probe executables were run.

```sh
p=research/work-items/RE-002-node115-percent-parking-link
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

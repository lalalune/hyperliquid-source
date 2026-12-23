# RE-002 #11387 · Can the Condvar call distinguish parking_lot 0.12.2 and 0.12.3?

Foundation dependency, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3e36436b84e83014231e93a0a7db8a280e46d160. Only this packet changes.

## Evidence

The parent table retained both releases from source positions. Previous
[mutex](../parking-mutex-tls/README.md) and [wait](../parking-condvar-tls/README.md)
builds used vendored 0.12.3 and separate consumers. The [offline log](offline.log)
now measures both complete functions **in the same Condvar link** for each
published archive. At ELF VA 0x5bb4c3e the target calls through 0x64e01f8
to lock_slow. Each linked probe calls the exact mangled symbol measured
in that build at wait + 0x5ce. The names differ between versions.

| FDE interval (exclusive end) | Object equal per release | Placed per release | Raw exception bytes |
|---|---:|---:|---:|
| 0x5bb4670–0x5bb4cfd | 1570/1677 | 1677/1677 | 64/64 |
| 0x5bb59d0–0x5bb606d | 1598/1693 | 1693/1693 | 52/52 |

Per release, zero raw-equal bodies and two placement matches. Same GNU ld
TLS relaxation and S-4-P placement assumptions as the linked packets,
including observed panic record addresses and differing path lengths.
No final masks. The binary consumer gives a 1709-byte lock and wait
differs at 49/1531 positions outside the combined relocation and TLS
fields. Each single-byte flip, TLS shift and exception perturbation fails.

## Reproduce

From repository root, with make fde-index and cached packages, fetch
once from crates.io or supply the two hash-pinned archives offline.

```sh
q=research/work-items/RE-002-i11387-crate-version-table/parking-release-pair
for n in 2 3; do
  curl -fsSL "https://static.crates.io/crates/parking_lot/parking_lot-0.12.$n.crate" -o work/pl$n.crate || exit 1
done
for n in c d; do
  bash "$q/build.sh" work/pair$n || exit 1
  bash "$q/replay.sh" work/pair$n >work/pair$n.out || exit 1
  cmp "$q/offline.log" work/pair$n.out || exit 1
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

Both clean builds agreed. Rust 1.95.0 ThinLTO with overflow checks.
The temporary library manifests omit dev dependencies and three inactive
feature forwards because offline resolution first failed on owning_ref.
This produces cfg warnings. No Rust source changes. Both locks use the
same six transitive and direct Linux packages from hl-node. The 0.12.3
source tree matches the vendor copy. Both archives retain MIT or
Apache-2.0 licensing. No captured binary or consumer execution.

Only lib.rs changes under src, adding arc_lock exports absent from these
default builds. These windows cannot select a release. Historical features,
other helpers and whole-ELF identity remain open. Additional attribution
for node115-harness-rematch-05-5bb4670 and node115-timed-acquire-5bb59d0
only. No new coverage or gate. Next check the other linked child at
0x5bb5650 and its standard library data.

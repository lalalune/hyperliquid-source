# RE-012 #3921 Info API guard removal and root contraction

Component info-api, shared Rust alloc dependency. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 182798e7465d540736ff1f8a537a903de3e64e24. Static analysis only.

## Reproduce

From repository root, Python 3.12.3, GNU binutils 2.42 and rustc 1.95.0.
Use the two locked offline builds prepared per info-api-role-singleton-remove
or run the loop below. The probe reuses its independent unique.rs, licensed
sysroot alloc and tikv-jemallocator. No executable is run from the capture.

```sh
set -eo pipefail
d=research/work-items/RE-001-node115-role-cache-freshness
for i in 1 2; do bash "$d/info-api-role-teardown/build.sh" work/midec25$i; done
q=$d/info-api-role-root-contraction
python3 -B "$q/check.py" work/midec25{1,2} | cmp - "$q/offline.log"
sha256sum -c "$q/MANIFEST.sha256"
```

## Evidence

Change types: non-ui
Test results: make doctor and make verify passed on base. Both prior
singleton packets replayed including manifests. make catalogue-check
reported stale research/catalogue/components.json.
Runtime logs: offline.log records the offline comparison including
compiler, lock hash, raw bytes, FDE extents and relocation rows.
Proof of change: the callback at 0x1570bf0 reaches the map removal
at 0x153aa70 which calls 0x156eeb0. The latter invokes 0x149dfc0,
whose two leaf sites both call 0x149d550. All four removal functions
already have foundation entries. No new text requested.

## Implementation and comparison

The opt2 probe emits 630 bytes for the 224-byte occupied helper.
Its two leaf calls are inside that body. Compare only object offsets
[0x1da,0x212) and [0x22e,0x258) against target VAs
[0x156eef4,0x156ef2c) and [0x156ef48,0x156ef72).
Both builds agree, 74/98 raw, 98/98 after six PC-relative placements,
no masks. The target decrements length before testing the flag.
On the flagged path an absent root routes to map/entry.rs 614:42.
Zero height reaches node.rs 618:9. Otherwise the first child at
+0x118 replaces the root, height decreases, the child parent clears,
and the former root is released with size 0x178. The slot resolves
to 0x635de30. Rust symbol roles are inferred from the compiled object.

Both 24-byte locations (VA minus 8192 for file bytes) and both paths
match including RELATIVE target addends versus source pool offsets.
These already have data coverage. Swapping locations fails, as do
all one-bit-per-byte mutations in the selected code and data.

## Results and limitations

Controller data candidate only, alloc assertion at [0x45c040,0x45c061),
33/33 raw, SHA-256 b1b22104583ceb9fa5956115eaa5c8dcccce466e55c25655b0b0500b6affe85d.
No overlapping data interval on base. No identity gate, whole helper,
unwind equivalence, initializer or runtime claim. Next trace the leaf
helper's actual parent rebalance targets and their checked preconditions.

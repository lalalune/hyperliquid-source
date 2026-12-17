# RE-002 · Tokio task destruction and paired task binding

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static placement from archived compiler outputs. No captured code ran.

## Result

The [linked image](linked-code.bin) matches all 20,701 bytes in
61 complete FDEs without masks. The [log](offline.log) lists every
range. The [comparison](linked-comparison.json) retains each compiler
input pointer, symbol, destination and rejected trial digest.

| Scope | FDEs | Unlinked equal bytes | Linked equal bytes |
| --- | ---: | ---: | ---: |
| Existing dependency intervals | 59 | 17,354 | 20,331 |
| Additional Stage drop methods | 2 | 342 | 370 |

The additional 185-byte methods begin at 0x3d0c0b0 and 0x5a40120.
Their compiler template comes from the registered Stage drop at
0x2ab7860. All three placements agree when each entire FDE is
withheld and its four destinations come from the other two methods.

## Evidence and limits

* The unlinked bodies and relocation fields come from
  [Wave 17](../RE-002-node115-concrete-crates-wave17-census/),
  [Wave 20 dependencies](../RE-002-node115-wave20-vendored-deps-census/),
  [Wave 20 core](../RE-001-node115-wave20-unattributed-a-census/),
  [Wave 5](../RE-002-node115-rust-vendor-wave5-census/) and
  [Z-forks](../RE-002-node115-zforks-wave3-byte-matches/).
  These are prior compiler outputs. This replay reconstructs placement
  and does not recompile the Rust censuses. The earlier license
  information and original negative results remain unchanged.
  Missing compiler destination names are recorded as null.
* In six OwnedTasks::bind_inner methods and 52 task destruction
  methods, test pairs within each identical compiler digest. Use
  adjacent pairs in address order except for the four interleaved
  callbacks described below. Exclude the measured FDE when deriving
  each placement. Reuse its peer's shared destinations. On the task
  destruction methods one early indirect field instead selects the
  other Arc::drop_slow slot in the scheduler pair.
* [Two scheduler methods](../RE-002-node115-tokio-scheduler-link/)
  at 0x5ce1f50 and 0x5cf78f0 independently identify a common pair
  of Arc::drop_slow slots, 0x64dfdb8 and 0x64dfdc8. The RELATIVE
  records and the earlier complete method hashes verify these lead
  to 0x5ce86d0 and 0x5ce8da0. For the held-out task method resolve
  the first such field to the slot unused by its paired method.
* Plain address order fails on the four 337-byte dealloc methods.
  Each trial differs at four byte positions. Instead follow the
  separate [task abort callbacks](../RE-002-node115-tokio-abort-link/).
  In each table slot two identifies the deallocator and slot five
  the abort method. The latter's conditional branch leads to the
  paired task drop. Sorting by these branch destinations pairs the
  interleaved methods and resolves all four bodies.
* [Independent verification](verify.py) uses GNU readelf and
  Capstone to check the FDEs, both scheduler helpers, task table
  references, every instruction field and the source hashes.
  Shifting all 778 fields individually by eight bytes produces
  807 differences. The 52 rejected Arc choices yield 58 differences.
  Single-bit changes at every byte position fail in all 20,701 cases.

This is a target-specific pairing result. It does not identify
erased task types or crate releases and establishes no general
linker order or whole-node equivalence.

## Offline replay

Run from the repository root with GNU readelf, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The two input roots are clean
exports of the pinned archived compiler data.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-cell-link
base=a33014b355f5db34786f6a688399d6d453874853
for rep in a b; do
    w=$(mktemp -d)
    git archive "$base" research/byte-windows.json \
      research/work-items/RE-002-node115-concrete-crates-wave17-census \
      research/work-items/RE-002-node115-wave20-vendored-deps-census \
      research/work-items/RE-001-node115-wave20-unattributed-a-census \
      research/work-items/RE-002-node115-rust-vendor-wave5-census \
      research/work-items/RE-002-node115-zforks-wave3-byte-matches | tar -x -C "$w"
    python3 -B "$p/rebuild.py" --input-root "$w"
    python3 -B "$p/verify.py" --input-root "$w"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

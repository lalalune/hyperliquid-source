# RE-012 #3911 | IP admission pool construction at 0x47710e0

Transport, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Developed at 177e5ce5dfdfd0743a498d04573ea04bf0886bf6, synchronized to
d638bfdf65833243643474e358b4b3a54efd3157. Static ELF VAs.

## Evidence

- Change types: non-ui
- Proof of change: [Full FDE and compiler comparison](results.json) and [placed compiler output](candidate.hex).
- Test results: Two builds, five tests each including three decoded callers and overflow boundaries.
- Runtime logs: [Offline Rust tests and static checks](offline.log). No captured execution.

The [independent constructor](../../../../src/node115-listener-prefix/pool.rs)
joins the [registry](../../RE-012-node115-ip-prune/registry-release/README.md)
and [observer factory](../compute-factory/README.md) as a separate probe.
It uses the existing locked dependency build. No listener API or crate
dependency change. The three 29-byte sequences at 0x2afa20d, 0x5a5e38b
and 0x5a5e3af supply the actual name, global capacity and local limit
for tests through slot 0x64e7520. They exercise global exhaustion and
refund, an empty local registry, lock registration, acquisition observer,
empty metrics table, sampling and the captured compute name.

The high three bits at 0x47710fb guard the doubled permit count.
The initial map is empty, limit retained, interval 60 and timestamp
absent. The lock constructor takes a clone and the compute closure
owns the original. The first 608-byte copy at 0x477132f saves the
configured observer before box allocation. Its cleanup at 0x47715da
uses this saved copy. After allocation the second copy at 0x477137b
prepares the observer mutex payload. The table initializer at 0x64965a8
has one RELATIVE entry pointing to sixteen FF bytes at 0x450150 and
three zero words. The compiler produces this empty representation
with a zero-sized hasher. Key, value and hash algorithm remain inferred.
Pool offsets 136 and 752 are unlocked, 792 enables sampling.

## Reproduce

Use the two dependency builds from [registry release](../../RE-012-node115-ip-prune/registry-release/README.md#reproduce).
From repository root, Python 3.12.3, Capstone 5, GNU readelf, rustc 1.95.0.

```bash
p=research/work-items/RE-012-node115-admission-diagnostics/pool-construction
python3 -uB "$p/replay.py" work/ia3911a work/ia3911b
sha256sum -c "$p/MANIFEST.sha256"
```

The replay compiles a single projection from the three Rust inputs,
sharing the allocator. [build.sh](build.sh) retains ThinLTO objects
with both inline thresholds 80. Tests substitute the recording observer
and omit its external teardown. The registry uses a raw mutex and
single-owner cleanup to preserve the guarded argument on unwind.

## Implementation and comparison

Propose replacing the 902-byte unmatched candidate in the transport
catalogue with this **unmatched** first-party candidate. Complete
0x47710e0..0x477165a, 1402 bytes, raw 1196 equal, placed 1354 equal.
Only signed S+A-P on zero relocation fields. All 40 fields agree,
including the +12 addend on the second table load. No masks. The
24 differing instructions address the two 608-byte temporaries at
rsp+0x140 and rsp+0x3a0 in opposite order. The replay checks these
differences explicitly and retains all 48 unequal bytes. Controls
reject changed destinations and mutations against the recorded comparison.

External bindings include previously validated drop bodies, the local
Display specializations, table and target source locations. Local lock
and Tokio source path records differ. The observer drop boundary and
guarded wrapper are projected onto the separately verified helpers.
This does not establish their emitted identity in this object, the
observer internals, LSDA, contention or an integrated node build.
No exact registration or gate. Next isolate the temporary ordering
in the observer builder and check the entire placed function again.

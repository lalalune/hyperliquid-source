# RE-010 #3919 exchange temporary auxiliary set lifetime

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Base b16f95c1eb07c698b9d0a926ae3ac421bc0543f7. From repository root

    p=research/work-items/RE-010-node115-exchange-funding/auxiliary-set
    bash "$p/run.sh" >work/set.log
    cmp "$p/offline.log" work/set.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    bash "$p/../auxiliary-tree-keys/run.sh" >work/tree.log
    diff -U0 "$p/../auxiliary-tree-keys/offline.log" work/tree.log

## Evidence

Change types: non-ui

Proof of change: previously the elapsed check and filter were independent
and the pointer vector comparison stopped at builder entry. Sampling::
select_auxiliary in src/node115-funding-read-reset now composes both
with construction of a borrowed key set. Its enum exposes the observed
intermediate state. Skipping a build, an admitted but empty result and
a date fault are distinct. No external report emission inferred.

| ELF VA | First | Second |
|---|---|---|
| Nonempty test | 0x54b7815 | 0x2be0a45 |
| Set builder | 0x51d1410 | 0x243c5e0 |
| Fill | 0x4ca9df0 | 0x1cf0b40 |
| Key pointer store | 0x4ca9ed8 | 0x1cf0c28 |
| Drop | 0x5242f10 | 0x24722c0 |
| Rejoin | 0x54b7a0d | 0x2be0c3d |

Runtime logs: offline.log records hashes, versions, FDE ranges, bytes
and common rows after comparing both layouts. The static interpreter
follows the elapsed-sampling date path through auxiliary-tree-keys
collection and continues into the build and drop calls. Prior packets
supply the date and collector disassembly. Inspect stack +0x120/+0x130
before drop as root, height, count. Node +98 holds length, +8+8i
borrows an original key and +104+8i selects a child. Require all vector
and node allocations freed with matching sizes at rejoin and original
keys intact. Successful allocation, in-place vector growth and snapshot
copy contracts only. The date fault stops at 0x162a41e before panic.

Rows give mode, input separator index (0 for leaf), threshold bits,
stamp date, count and keys. First is [2024<<13|17,1,0], latest input
[date,2,0]. Zero date pairs with threshold -1. Values are 1000+i.
After the divider 0 means skip, 1 precedes count and selected keys,
2 means fault. Rust uses sample, then select_auxiliary with the existing
packed date crate and checks borrowed key identity. No captured execution.

Test results: both profiles matched 210/210 per layout (90 skips,
80 builds including four empty, 40 faults). Both pointer displacement
mutations and final root deallocation size corruption detected. An
earlier mutation at 0x247251b was ineffective because the conditional
move selected leaf size. The 1176-case prior comparison replayed with
only lib.rs and sampling.rs source hash differences. No compiled identity,
masks, registration, allocator equivalence or gate claimed. Next resolve
the indirect sort for at least 21 retained keys at slot 0x64e4e30.

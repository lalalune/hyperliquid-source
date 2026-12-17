# RE-009 #3910 · Stale RocksDB checkpoint staging before creation

Storage, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial checkout 21b22d3de26cef6c1f8f3da41789a11ed53d55c0.
[Replay base and results](after.txt). Static evidence only.

**Finding.** The checkpoint implementation derives a sibling path ending
in `.tmp`. It has no test here for a previous failure, marker, owner or age.
It attempts cleanup on every staging probe result except NotFound. Cleanup
is best effort and flat. Even a failed directory deletion leads to a create
attempt. A create error triggers another cleanup pass and survives that pass.

## Observations

[ELF VAs, bytes, RELATIVE records and branch checks](target.txt) extend the
[parent packet](../README.md). Attribution uses the native range hashes and
the checkout's `src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb/`
sources `utilities/checkpoint/checkpoint_impl.cc` lines 38–70, 80–116 and
181–187, `include/rocksdb/status.h` and `db/c.cc`. Embedded source and
log strings at 0x95ead0, 0x43fc3b, 0x4455da and 0x44a660 corroborate the
helper and line numbers.

* The first-party caller at 0x1698c00 constructs the object before its
  [optional final-directory removal](../../RE-009-node115-checkpoint-removal-retries/README.md).
  From 0x169707f, slot 0x64e20e0 reaches 0x5d341d0. Its call at 0x5d341fd
  installs the vptr via 0x61e05bb–0x61e05ce. The address point is
  0x64d7d20 + 16. The C handle wraps this pointer at 0x5d34266.
* Both removal outcomes join at 0x1698c70. On successful path conversion,
  0x1696f11 calls through 0x64e20d0 with EDX zero. The C binding loads
  slot zero through the handle at 0x5d342c8–0x5d342ea. Its call at
  0x5d34301 thus reaches 0x61e6b70 via 0x64d7d30. A nonzero Status
  goes to SaveError at 0x5d34310. Rust tests the error pointer at 0x1696f1c.
* FileExists (+0xe8) on the **original** destination precedes trimming.
  OK produces InvalidArgument (4, “Directory exists”). Only NotFound
  (1 at 0x61e6d5e) proceeds. Other codes propagate at 0x61e6d62.
  Thus a surviving final directory can prevent any staging cleanup.
* 0x61e6e06 finds the last non-slash. If reached, empty and slash-only
  names yield npos and code 4 via 0x61e7080. Otherwise the prefix through
  that byte takes the four bytes at 0x434352. For example, `a//b///`
  gives `a//b.tmp`. Both prefix lengths 15 and 16 reach the same append
  across the inline/allocated split at 0x61e6e61. R14 points to the
  resulting string at rbp−0x360 for cleanup and CreateDir.

## Normal returns from CleanStagingDirectory (0x61e16b0)

The EnvWrapper comparisons identify slots, including paths that forward
through wrapped environments. The actual runtime Env remains unresolved.

| Condition | Next operation |
| --- | --- |
| Staging FileExists code 1 at 0x61e181f | Return without listing or deleting |
| Code 0 or any other code except 1, including IO error | Log status and call GetChildren (+0xf0) |
| Listing fails, even with partial entries, or succeeds empty | Both 0x61e1a3b and 0x61e1a53 can skip to 0x61e1cfc for DeleteDir |
| Successful nonempty listing | Append staging, slash (0x43709d), child in vector order. Call DeleteFile (+0x100) once per entry |
| File deletion succeeds or fails | Format and log the status. Both string storage paths advance by 0x20. The end comparisons at 0x61e1cf6 and 0x61e1fb9 select another child or DeleteDir (+0x120) |
| Directory deletion succeeds or fails | Log and return. No recursive call, retry or propagated cleanup Status in this helper |

After 0x61e6f74 all four CreateDir (+0x110) call sites converge on the
create status check at 0x61e7159. Zero leads to DB +0x328 (DisableFileDeletions
for the [DBImpl address point](../../RE-009-current-manifest-pointer-115/checkpoint-save/README.md)).
Nonzero reaches the failure log and 0x61e71ca with the same R14. The caller
moves the saved status at rbp−0x3e0 to the result at 0x61e71cf–0x61e720e.
No second CreateDir occurs on that edge. Later failures can also enter this
shared block. These observations establish attempts, not successful removal.

## Replay

From repository root with Python 3.12.3 and GNU binutils 2.42.
[Before](before.txt) records the parent call site, a scoped Markdown search
(no hit) and the same pure filename regression as [after](after.txt).
The compile line containing an absolute checkout path was omitted.

```bash
make index fde-index
p=research/work-items/RE-009-node115-rocksdb-checkpoint-properties
d=$p/staging-cleanup
git grep -nE '0x1696f11|0x5d342b0|0x61e6f74|CleanStagingDirectory' HEAD -- "$p/README.md"
git grep -liE '61e16b0|CleanStagingDirectory' 21b22d3de2 -- 'research/work-items/RE-009*/*.md'
mkdir -p work/w6/tmp
python3 "$d/check.py" > work/w6/stage-replay
cmp "$d/target.txt" work/w6/stage-replay
export CARGO_TARGET_DIR="$PWD/work/w6/target" TMPDIR="$PWD/work/w6/tmp"
cargo +stable --version
rustc +stable --version
cargo +stable test --locked --offline --manifest-path src/node115-db/Cargo.toml \
  --test checkpoint_file_inventory -- --test-threads=1
```

The [check](check.py) reads .text at VA−0x1000 and literals at VA, with
no byte masks. It checks indexed extents against native records for dependency
bodies and reports caller hashes separately. FDEs bound extraction only.
It follows direct jumps to the next listed events, treating calls as returning
except stack failure and length throws. An initial check stopped at
`AssertionError: 0x61e6bc6`. GetDBOptions and GetEnv are now explicit setup
calls. Seventeen reachability checks, two prefix lengths and ten paired branch checks pass.
Flipping each JE/JNE in an isolated instruction copy rejects all ten controls.
The comparisons and call arguments are also available for manual inspection.

The Rust tests cover filenames only. No captured execution, filesystem
cleanup, new implementation, equivalence or gate claim. The static checks
do not model exceptions or prove path feasibility for a particular backend.
Next resolve the selected Env's GetChildren filtering and error translation.

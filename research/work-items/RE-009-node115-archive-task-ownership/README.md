# RE-009 · Archive task ownership and delivery

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` plus local storage work.

## Which task owns the result?

The two spawn calls at 0x2a1934e and 0x2a0afd5 lead to distinct
80-byte tables. Each has seven relocated entries followed by three
offsets consistent with Tokio's task trailer, scheduler and identifier.
The cell destructors independently use the two different trailer offsets.

| Operation | Spawn | Table | Run | Read output | Trailer |
| --- | --- | --- | --- | --- | --- |
| Point | 0x2b3ddb0 | 0x6449510 | 0x2b2be60 | 0x2b16f30 | +0x420 |
| Range | 0x2b3daa0 | 0x64494c0 | 0x2b230d0 | 0x2b16880 | +0x78 |

Both handle polls call slot +0x18. The range routine at 0x2b16880
passes the trailer to the readiness check and returns directly when
unreadable. Otherwise it saves the 64-byte stage, replaces its tag at
+0x38 with 2 and requires the saved tag to be 1. The success path moves
32 bytes from +0x40, dropping an existing output unless its tag is 2.
The other path references `JoinHandle polled after completion`.
Those tags describe this layer only.

The saved range stage at 0x2ab3a40 and in-place cleanup at 0x2ab3bf0
are separate 80-byte routines. Each reaches 0x2aa2690 for the result.
The compiler emitted two linked copies of that result destructor. Both
were checked including the calls through different local symbols.
The vector loops in 0x2aa2690 and the pending output cleanup at
0x2a99020 use the same row destructor and 0x3e0 stride. The [reader
and tasks](../RE-009-node115-archive-joins/probe.rs) use the production
archive types. No synthetic task layout was substituted.

## Extents and limits

[Records](records.json) preserve the FDEs, [compiler bodies](rebuilt.hex),
57 four-byte PC32, PLT32 or GOTPCREL fields with addend −4 and the two
unmatched spawn pairs. The nine complete matches total 1,660 bytes with
1,436 equal raw and all 1,432 non-relocation bytes equal. Eight are Rust
drop glue and one is Tokio range output. They add only dependency credit.

The Rust spawn functions take 720 and 744 bytes against 747 and 771.
The verifier binds each table by its live spawn and checks the actual
cleanup calls in each build. Rust uses a five-byte jump in the range
output slot. Only the destination body matches. The panic path's file
ends in src/runtime/task/core.rs in both builds, at 427:22 on the target
and 422:22 in Tokio 1.52.3. Exact version, paths and line data remain
open. The row release is 693 against 555 bytes and point result release
773 against 792. The task run bodies and other slots have no identity
claim here. Neither a milestone nor full storage equivalence follows.

## Evidence

Change types: non-ui

Test results: Run `bash research/work-items/RE-009-node115-archive-task-ownership/check.sh`
from the repository root with the same offline Rust 1.95.0, RocksDB and
Snappy inputs as [archive joins](../RE-009-node115-archive-joins/check.sh).
The [verifier](verify_task.py) rejects one-bit changes at every byte of
the nine target bodies and all 20 changed table fields. It also checks
the second result implementation and its operands.

Proof of change: [Offline logs](validation.txt) cover repeated suspension,
completion, partial and malformed ranges, cancellation and worker failure.
The first portion rechecks the earlier archive packet. Its windows are
excluded from this count. The captured node was never executed.

The [join packet](../RE-009-node115-archive-joins/README.md) documents the locked dependency update and the [report comparison](../RE-009-node115-archive-joins/replay.py) used for the current Linux replay. Both linked spawn excerpts remain rejected.

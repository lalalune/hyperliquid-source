# RE-009 • Asynchronous archive reads and task failures

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` plus local storage work.

The [async-reader feature](../../../src/node115-db/archive-block/async_reader.rs)
wraps the [synchronous reader](../../../src/node115-db/archive-block/reader.rs).
The [native probe](probe.rs) links that same file against the real storage
crates. It supplies two poll sites so the compiler emits the standalone
point future. A first attempt using only a poll adapter also gave a
967-byte body, but the output pointer handling differed. It was excluded.

## What the caller passes

The [selector](../RE-001-node115-evm-block-selector-lowering/README.md)
at 0x2a0bf50 copies the 40-byte reader and chosen height into the nested
future and calls 0x2a191e0 at 0x2a0c08e. At 0x2a0c02f it also copies a
byte and 16 adjacent bytes. The range caller reads the same shape at
0x2a0ad05. Neither read inspects that argument. A generic copyable
context keeps this question open. The probe uses IpAddr as a layout
hypothesis. Its two variants exercise different inputs without networking.
A byte array of the same length put the outer state at +0xa8 instead
of +0xb9. Matching the tagged layout alone cannot identify the type.

The point poll saves the formatted operation string at +0x30 and a nested
future at +0x48. Its task captures the reader and requested height. The
three data references at 0x6445158, 0x43f12f and 0x449dde spell the
shared name and point/range suffixes. The two 4-entry relative jump
tables at 0x6012fc and 0x60130c dispatch initial, completed, poisoned
and suspended states. Both tables are checked against the rebuilt ELF.

| Path | #115 observation | Reconstruction |
| --- | --- | --- |
| Pending point | 0x2a1937c compares 4, writes 3 to inner state and output, then 3 to outer state | A second poll may still be pending |
| Missing or unreadable | 0x2b2c078 calls the typed point read. The 2 arm at 0x2b2c085 stores error tag 0 and retains the height | InvalidHeight with the request key, even if the stored header has a different number |
| Worker failure | Both 0x2a19436 and 0x2a0b07b call 0x29b0880. The formatter uses a string reference and JoinError display with a colon and space | Error tag 2 with the task label and diagnostic |
| Bad bounds | 0x2a0ad1f checks subtraction and 0x2a0ad25 rejects the all-ones difference before increment | Reversed ranges and the entire u64 interval return the rejection outcome before spawning |
| Range completion | 0x2a0b0ec compares the accepted count with end minus start plus one. 0x2a0b120 drops each partial row with stride 0x3e0 | Preserve sparse results in the reader. The complete-range projection rejects a gap or malformed row |

0x2a0acc0 includes the EVM store caller at 0x6444f08 as well as the
reader and task code at 0x6445168 and 0x6443d58. Observed outer tags
are 9 on rejected input or count, 0x27 on error, 0x28 on success and
0x29 on suspension. The projection preserves those distinctions.
It does not specify an RPC error name, expose the stored diagnostic
to clients or claim a match for that entire FDE.

## Error dispatch correction

The earlier [formatter probe](../RE-009-node115-db-cgu-logic-byte-matches/README.md)
matched instructions with a different order for variants 1 and 4 and
a shorter limit message. Its original evidence is retained. The signed
offsets at 0x47b390 lead from 0x16940b0 to +0x1b, +0xf3, +0x87, +0xbd
and +0x51 in tag order. The five formats are at 0x44112c, 0x44e538,
0x431809, 0x447e15 and 0x43ef2c. Tag 1 displays the daily limit and
tag 4 displays decode text. Tag 2 takes a single-word error. Its
adapter 0x1695cd0 jumps to 0x14566a0, the Debug formatter of anyhow::Error, so
the text includes the causes of the error (corrected by
[RE-009-i3910-storage-reference-check](../RE-009-i3910-storage-reference-check/README.md)). The display table,
complete strings and output are tested separately. This establishes
no enforcement policy or daily counter. The two text payloads use
String as a projection. Exact upstream payload type names remain open.

## Byte accounting

| Complete target FDE | Bytes | Raw equal | Source |
| --- | ---: | ---: | --- |
| 0x2a191e0 | 967 | 857 | First-party point poll |
| 0x29e6c90 and 0x29e7380 | 470 | 414 | Rust core drop of point and range futures |
| 0x29ec2f0 and 0x29ec150 | 190 | 174 | Rust core drop of nested tasks |
| 0x29f5570 | 50 | 42 | Rust core reader drop |
| 0x2a02770 and 0x2a02070 | 109 | 91 | anyhow formatting and literal message |
| 0x16940b0 | 297 | 243 | Existing display window, rechecked only |

The eight new windows have 1,578 of 1,786 raw bytes equal. Only actual
four-byte PC32, PLT32 and GOTPCREL object relocations are masked.
The point poll has 855 equal bytes outside 28 relocations. The verifier
resolves every displacement and checks live source code against the
object, including the table addend of 12. It checks target and local
panic locations separately. Source paths and line numbers differ.
For the two message helpers the fixture instantiates both literal and
dynamic diagnostics. The rebuilt join formatter inlines part of that
work, so its direct edge differs. The task spawn, handle poll and shared
formatter remain unmatched. [Records](records.json) retain linked bytes
for these gaps, raw comparisons and caller bodies. Dynamic dispatch,
TLS layout, unwinding, scheduling, transitive helper identity and
whole-component identity remain open.

## Evidence

Change types: non-ui

Test results: Two locked offline release builds with Rust 1.95.0,
ThinLTO, overflow checks, Tokio 1.52.3 and the local anyhow 1.0.86
produced identical executables. Tokio is a reconstruction choice.
All 19 archive tests passed in both debug and release with the index
and async features. No captured executable was run.

Proof of change: Run `bash research/work-items/RE-009-node115-archive-joins/check.sh`
from the root with the locked dependencies and native RocksDB and
Snappy archives cached. A single blocking worker held by channels
forces both pending states. The fixture then releases it and checks
real RocksDB reads, rejected bounds, missing and corrupt rows, the
maximum height, a queued cancellation and an intentional worker panic.
Only synthetic data is written under a fresh temporary directory.

Runtime logs: [offline checks](validation.txt), [rebuilt objects](rebuilt.hex)
and [verifier](verify_join.py). One bit is flipped at every position
of all nine bodies, including masked fields. A separate control set
changes 276 bytes individually in the dispatch tables and literals.

## Replaying the original archive types

The [wire snapshot](wire-snapshot/) retains the three sources from before
encoding and submission. The manifests check both versions. To reproduce
the earlier evidence, the reader, probe and locked path dependencies must
also match. Commit `585dbfbc23` added a local shlex dependency to node115-db,
and `1ca21f0ecc` changed the reader and fixture to use Debug for Join.
The old verifier still expects Display at `0x16940b0 + 0x96`.

Run the following in Bash from the repository root with local Git history
and the cached native dependencies. It checks the historical inputs in a
new directory under `work/`. The live Join regression uses the current
reader and [reference check](../RE-009-i3910-storage-reference-check/README.md).

```bash
set -euo pipefail
export GIT_NO_LAZY_FETCH=1 CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0
p=research/work-items/RE-009-node115-archive-joins
base=e4b05ad0e9e6e831fe1ac37c286146fb43a5167f
(cd "$p" && sha256sum -c MANIFEST.sha256)
mkdir -p work
w=$(mktemp -d "$PWD/work/archive-wire.XXXXXXXX")
git archive "$base" -- src tools research/work-items/RE-002-node115-std-census \
    research/work-items/RE-009-node115-{archive-joins,archive-admission,archive-task-ownership,archive-value-ownership,db-shard-guards} \
    research/work-items/RE-009-i3910-block-reader-emulation-115 | tar -x -C "$w"
ln -s "$PWD/artifacts" "$w/"
mkdir -p "$w/work"
for f in lib.rs wire.rs transaction.rs; do
    cmp "$p/wire-snapshot/$f" "$w/src/node115-db/archive-block/$f"
done
(cd "$w" && for d in "$p" research/work-items/RE-009-node115-archive-{task,value}-ownership; do
    (cd "$d" && sha256sum -c MANIFEST.sha256) || exit 1
done)
(cd "$w" && bash "$p/check.sh" "$w/work/native")
```

On Linux x86-64 with Rust 1.95.0, both historical locks resolved
offline. The native fixtures passed. The task report passed, and all
53 retained object sections across the three probes matched the original
11,795 bytes. Two report checks still failed. The 339-byte JoinHandle poll
already excluded at `0x2e4b3d0` had different immediates at offsets 38 and
204, and the value report had 93 changed compiler-generated symbol IDs.

With the current wire sources and scratch locks for shlex, the value
verifier stopped earlier at `0x1769c30 + 65`. The linked drop refers to
`TransactionSignedWire` instead of `TransactionWire`. Both rebuilt callees
were 644 bytes. The target callee is 637 bytes. This remains an open
binding. No historical report or comparison rule changed.

## Replaying on the current dependency graph

The selected sources and original records come from `aa3f809232a9bc21b84802f8733004e7b913e34c`. On main `fce9f91c7e1c2e364a0d7f9bfc61334400cebed1` the locked build required two local dependencies of the latency reader. Refreshing the lock preserved every crates.io version and checksum.

The Linux replay initially failed the final report comparison. All four compiler byte files were identical. The differences were compiler-generated symbol identifiers and link displacements in five already rejected excerpts. [The report check](replay.py) compares the original records after removing Rust hash suffixes, anonymous symbol hashes and LLVM unit identifiers from symbol names. In the length-mismatched `unmatched` and `spawns` excerpts alone it also skips external direct call and jump operands and final RIP-relative displacements. Their sizes, all remaining instruction bytes and native references stay checked. No matched body receives an additional mask. No rejected excerpt receives credit.

The [header check](../RE-009-node115-archive-header-layout/check.sh) rebuilds the existing admission probe in this same Cargo graph. It leaves the earlier admission records intact. The new header and admission comparisons still fail as complete bodies.

## bytes pin of the archive-block crate (#3910)

`src/node115-db/archive-block/Cargo.toml` now patches `bytes` to the vendored 1.11.1
(`src/node115-l1-block-number-precompile/vendor/bytes-1.11.1`) instead of 1.12.2, so the
manifest digest in [MANIFEST.sha256](MANIFEST.sha256) is re-pinned. Reason: #115 links a
`bytes` release older than 1.12.0. At 0x26b51e8 the range-scan pair drop passes `&mut data`
(`add rdi, 0x60`) to the Bytes vtable drop
([RE-009-i3910-archive-pair-drop](../RE-009-i3910-archive-pair-drop/README.md)). Lane
i11390 found the same 1.11 drop signature independently
([RE-002-node115-btree-bytes-rows](../RE-002-node115-btree-bytes-rows/README.md)).

The `Cargo.toml` and `Cargo.lock` of this packet are unchanged and still resolve bytes 1.12.2.
Only the root `[patch]` table of a build applies, so the change does not reach `check.sh`.
On the #3910 lane box the offline registry lacks alloy-primitives, so `check.sh` stops at
dependency resolution there. Instead, a copy of this packet with the path-patch table of
archive-block was built twice (`--offline --locked`, Rust 1.95.0, same profile and
RUSTFLAGS) and checked with the unmodified `verify_join.py`:

- bytes 1.12.2: output identical to [validation.txt](validation.txt), and the report check
  passes against the committed records (9 bodies, 8 windows, 1,786 B; unmatched 720, 339
  and 246 B).
- bytes 1.11.1: the 9 matched bodies and the caller checks are unchanged. The unmatched
  `JoinHandle::poll` excerpt 0x2e4b3d0 changes from 339 to 498 B (the target has 354 B), so the
  report check stops on that open body. It stays unmatched; no window gains or loses credit.

The two executables differ from the one in validation.txt only because the copy is built at
another path. The runs, and the archive-block and hl-node test runs with bytes 1.11.1, are in
[bytes-pin.log](../RE-009-i3910-archive-pair-drop/bytes-pin.log).

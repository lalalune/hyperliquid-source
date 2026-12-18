# RE-004 #3913: queued classifier failure ownership

- Component: fees through dependency-owned queued classifier execution.
- Sole target: Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: coordinator snapshot `b659f4b9e`, branch `codex/next-ten-27`, worker 27.
- Claim: new exception-routing and state-publication proof, plus an independent
  Rust effect model. **Not** a native callback replacement or identity match.
- Observations are instructions, FDE/LSDA entries, relocations and data bytes;
  callback/catch/registry names are inferred roles supported by dependency
  attribution. External callees and personality actions remain premises.

## New question and overlap

Prior split-TLS and block-drain packets observe ordinary callback invocation
and registry release. They do not recover the complete failure routing of
`0x371fb10`. The local-consume packet at `c76743354` implements a different
entry, `0x35c6260`, which does not consume the capture sentinel and uses an
unwind-resume cleanup. Those semantics cannot be substituted for this callback.

Checked fee mapped-inventory, seed records (empty reference seed list), current
Markdown/Rust packets, and **all 110 registry shards**, not just root windows.
The registry already includes dependency matches for `0x5bc0580`, `0x5bc2520`,
`0x5bc29c0`, and `0x5bbf660`. Thus no new function/byte credit is claimed for
those helpers. This corrects the incomplete overlap interpretation in the old
block-drain narrative; its authored files/raw evidence are left intact.
No registered window was found for `0x371fb10` in this snapshot.

The prior block-drain packet is absent from this coordinator snapshot but
preserved in commit `178cfe10effc31d5ea1761342421d4e41b3e1836`.
`prior-snapshot.json` retains its original record hash and three body hashes;
replay confirms all three still match the target. This is snapshot absence,
not target-byte drift. Replay does not require the historical Git object.

## New binary findings

All coordinates are original ELF VAs, exclusive ends. Actual FDEs are
`0x371fb10..0x371fdae` (670 bytes) and contextual termination helper
`0x5bbf660..0x5bbf679` (25 bytes). Both decode completely; every internal
branch lands on an instruction boundary. The static 695-byte inspection scope
is not an identity or component-coverage denominator.

The LSDA distinguishes unwind routing that prior ordinary-path observations
cannot. The model assumes the indicated Rust panic handler is selected and
the catch helper returns; arbitrary exception classes are not proven caught:

| Call site / operation | Landing | Result |
| --- | --- | --- |
| `0x371fce3`, missing capture | `0x371fd9b` | termination helper; no catch, old-result cleanup or completion |
| `0x371fcf5`, subtraction failure | `0x371fd65` | catches payload, then replacement/completion path |
| `0x371fbb8`, classifier adapter | `0x371fd65` | same catch path |
| `0x371fc22`, old payload destructor | `0x371fd00` | allocation cleanup, publish new record, terminate before latch exchange |
| `0x371fcaa`, wake helper | `0x371fd42` | conditional registry unpin/release, then terminate |
| `0x371fcc4`, normal registry release | `0x371fd9b` | terminate |
| `0x371fd57`, registry release during unwind | `0x371fd5f` | termination slot `0x64df4c0` |
| `0x371fda0`, termination helper | `0x371fda8` | same termination slot |

The capture byte at context+0x80 is changed to 2 **before** testing its old
value. Old value 2 takes the first row even when subtraction would also fail.
Its Location resolves to `z_vendor/rayon-core/src/job.rs:119:46`.
Unsigned subtraction accepts equality; the queued adapter receives DL=1 and
the saved original capture byte, not the newly stored sentinel.

At `0x371fd65`, the exception pointer goes to slot `0x64dfe88 -> 0x5bb19f0`.
After it returns, `lock dec` updates the global word via
`0x64dfe90 -> 0x6500090`, a plain decrement updates `fs:-0x460`, and a byte
store clears `fs:-0x458`. RAX/RDX become result words 1/2; tag becomes 5.
**Word 3 is not established:** this landing does not assign R13, although
publication later writes R13 at context+0x18. The model represents it as
unknown, not zero or the previous word. Catch/personality behavior inside
`0x5bb19f0` is not independently recovered.

Old-result destruction precedes publication. If that destructor unwinds,
`0x371fd00` still releases its nonempty allocation using the existing
size/alignment rule, publishes all four new words at `0x371fd2c..0x371fd3c`,
and terminates. It neither retries destruction nor signals completion.
The release call itself and transitive allocator behavior remain external.

After successful replacement, Boolean-1 pin increments the registry word;
`INC; JLE` is not a sign-bit-only check of the incremented value. Its OF flag
means old `0x7fff_ffff_ffff_ffff` increments to `0x8000_0000_0000_0000`
without taking JLE; old signed-negative values take it directly to UD2,
without calling the termination helper. This is an arithmetic
boundary observation, not permission to construct invalid live refcounts.
The latch exchange to 3 precedes wake (only old latch 2), and wake failure
unpins before termination. The model does not prove cross-thread lifetime.

The termination slot resolves to `0x5bbf660`, already attributed by the
licensed dependency comparison to Rayon `AbortIfPanic::drop`. Its pointer
argument references the diagnostic prefix `Rayon: detected unexpected panic;
aborting` followed by newline. ESI is 87; all 87 referenced bytes are retained
without assuming they form one text string. It calls `0x5c9b900` and then
`0x5c9b050`. These targets are identified, not newly reconstructed or executed.

## Replay, tests and measured comparison

From repository root, with no required arguments:

```sh
python3 -B research/work-items/RE-004-i3913-fees-ownership-callback-failures/replay.py
(cd research/work-items/RE-004-i3913-fees-ownership-callback-failures && sha256sum -c MANIFEST.sha256)
```

Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, rustc 1.95.0
(59807616e 2026-04-14), Linux x86-64. Initial inspection used GNU objdump 2.42
`-d -Mintel` at the FDE bounds. Replay only parses the captured ELF. It runs
newly authored Rust tests/builds sequentially in temporary ignored `work/`
directories, then removes them. No network, target execution or services.

`observations.json` records full-body hashes, complete call/branch edges,
LSDA bytes and eight call-to-landing associations. `selected.tsv` has 49
selected original instruction witnesses, not a full dump. Twelve changed
instruction-byte controls and three changed-record controls are rejected.
`prior-snapshot.json` supports the target-drift check described above.

`callback.rs` is MIT, independently authored, dependency-free Rust. It models
the full callback's effect ordering with supplied external outcomes. Six tests
include 3,645 capture/span/latch combinations, nine refcount boundaries checked
against independent ZF/SF/OF arithmetic, 81 panic-counter boundary pairs,
normal order, caught/uncaught failures, cleanup failure publication and wake
failure release. Six mutated models are rejected, including falsely catching
missing capture, wrong counter decrement, wrong queued flag/latch predicate,
inventing word 3, and incorrectly testing the incremented count's sign.
Non-Boolean capture and invalid count examples are arithmetic controls only.

The old payload destructor (including its unwind allocation cleanup), adapter,
catch runtime and registry destructor are supplied outcomes; memory layouts,
real unwinding, allocator effects and concurrent refcount changes are not
implemented by this model. Counters use wrapping machine arithmetic without
asserting that every input is a valid runtime state. It is not a pointer-level
Rust implementation of the complete native function.

Two rustc library builds are byte-identical. The entire `callback_transition`
symbol is compared to the entire native callback: **extent mismatch**, with
exact lengths and hashes in `comparison.json`. The model's trace collection,
explicit failure inputs, output layout and ABI differ intentionally. No masks,
trimming, transplanted bytes, raw match or normalized identity credit. This
comparison makes the implementation limit measurable; it is not a replacement
for target differential execution. No Cargo graph or lockfile is needed.

## Verification and remaining gaps

`make -j2 doctor verify` ran. Doctor completed; verification authenticated
artifacts/imports then failed at the existing packet digest mismatch
`src/clearinghouse/src/margin_tiers.rs`. No bypass or repair was made.
`make -j2 reproduce` passed, reproducing both existing inventories. Logs remain
under `work/worker27/`; focused replay output is retained in `offline.log`.
Full suite/catalogue checks and registry updates remain coordinator-owned.

No gate requested. Remaining gaps: LSDA personality/action/type-table semantics,
catch-runtime internals, allocator/diagnostic/abort closure, the native callback
ABI, live ownership and full fee identity. Next bounded question: establish
exact catch-runtime ownership of the returned payload and global/TLS counter
updates without treating the unknown fourth word as initialized state.

Final focused replay passed from repository root. A development replay
correctly rejected stale comparison metadata after a model edit; the original
failure log is `work/worker27/callback-pre-final.log`. Final comparison metadata
was regenerated and the unmodified-source replay passed.

Final packet-directory replay and all eight manifest entries passed. Final
`make -j2 verify` reproduced the same pre-existing `margin_tiers.rs` digest
failure (exit 2); `git diff --check` passed. No full-suite/catalogue claim.

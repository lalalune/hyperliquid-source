# RE-004 #3913: classifier registry ownership and linked-block drain

- Component: fees through dependency-owned classifier job/registry teardown.
- Sole target: Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source base: `b2ebe0cd1d76501f989f9c9251794657670d54b6`, branch
  `codex/next-nine-27`, created from successfully fetched main. Worker 27.
- Claim: newly resolved ownership edge and independent Rust implementation of
  one complete 116-byte helper's operations, with a measured extent mismatch.
  No full fee, registry, concurrency, allocator or binary identity claim.

## Missing question and overlap

The split-TLS packet identifies callback `0x371fb10` but leaves scheduler
ownership incomplete. The job-result and latch-notify packets cover different
callbacks. Worker 27's prior `c76743354` implements the local consumer and
single-result cleanup; its branch remains untouched. This packet instead asks
what the queued callback's last registry-reference release owns and follows
its linked-block drain into a previously unimplemented executable function.

Reviewed the latest issue history, prior worker branches/packets, current
`src/node115-fees` selection/lib code, fee mapped-inventory records,
`research/byte-windows.json`, and digest-bound seed catalogue (empty reference
seed list). Searches of current Markdown packets, source and registered windows
found no recovery/implementation of `0x5bc0580` or `0x5bc2520`.
Existing callback and allocator observations are context, not new function credit.
No shared registry, source, generated file or acceptance gate is changed.

## Original observations

Coordinates are original ELF VAs; all ends are exclusive. Replay authenticates
actual FDEs and fully decodes these ranges, checking internal direct branches:

| Range | Bytes | Role in this packet |
| --- | ---: | --- |
| `0x5bc0580..0x5bc05f4` | 116 | New complete linked-block drain implementation |
| `0x5bc2520..0x5bc29ba` | 1,178 | Registry destructor ownership context |
| `0x371fb10..0x371fdae` | 670 | Previously identified classifier callback context |

The 1,964 decoded bytes are a static accounting scope, not an identity score.
`observations.json` contains full-body hashes, all decoded call/branch edges,
relocation identities and both contextual LSDA call-site tables. `selected.tsv`
contains 64 selected original instructions, not whole disassembly dumps.

After publishing its four result words, the callback reads its Boolean at
context+0xa0 and dereferences context+0x88 to obtain the registry allocation.
The Boolean-1 path increments its first word before publishing completion.
The callback exchanges context+0x90 with 3; only previous state 2 calls
`0x5bc0de0(registry+0x1d8, context[+0x98])`. Afterward the nonzero-Boolean
path decrements the saved allocation's first word. A zero result calls slot
`0x64e0be0` with a pointer to that saved allocation pointer. The relocation
resolves to **`0x5bc2520`**, not the fee record release helper. The wake call's
LSDA landing `0x371fd42` performs the same conditional decrement/release.
Only Boolean values 0/1 are interpreted; other bytes are not valid fixtures.

The registry destructor dereferences its input. Its queue state is embedded at
allocation+0x80: head at +0x80, block pointer at +0x88, tail at +0x100.
Normal teardown inlines the same block-drain loop at `0x5bc25c3` and
`0x5bc2781`. On an exception from the first child release at `0x5bc257a`,
LSDA selects `0x5bc28c0`. That path processes remaining children and then passes
allocation+0x80 to **`0x5bc0580`** at `0x5bc2914` before later field cleanup.
The initial child release slot resolves to `0x5bc29c0`; its internals stay open.
This links the new helper to fee-classifier ownership on both normal and
exceptional teardown, without claiming the whole registry destructor recovered.

The standalone drain's complete operations are:

1. Read tail at input+0x80, head at input+0, block pointer at input+8.
   Clear bit zero of both indices; do not modify the input metadata.
2. Until the indices are equal, test `(index & 0x7e) == 0x7e`.
   When true, read the current block's first word as its next link **before**
   requesting release, then continue with that saved next pointer.
3. Increment the index by 2, wrapping in 64 bits, and repeat.
4. Always release the final block, including when the masked interval is empty.

Every release supplies `(block, 0x5f0, 0)` to relocation slot
`0x64df4a0 -> 0x635de30`; 0x5f0 is 1,520 bytes. There is no null-pointer guard,
job invocation, element destructor, metadata store or exception landing in this
116-byte body. These are requests to an unresolved allocator implementation.
Names such as registry, queue, block and reference count are inferred roles;
original source types and precise dependency version are not recovered.

## Implementation, controls and comparison

`drain.rs` is independently authored MIT Rust with no dependencies. It traverses
real supplied links and invokes a supplied release callback; it is not merely
a decision table. The caller must provide valid state and enough linked blocks
for the modular interval, exclusive ownership, and a non-unwinding release.
The injected callback changes the ABI from the target's fixed release slot;
this is an operational reconstruction, not a link-compatible replacement.

Five tests cover exact field offsets, empty intervals, both low tag bits,
positions immediately before/at/after block boundaries, multiple blocks and
u64 wraparound. An independent division-based oracle checks 33,280 short
intervals (256 starts x 130 lengths). The release fixture invalidates each link,
so reading it after release fails. Fixtures also verify release arguments,
order, exactly-once requests and unchanged metadata. No invalid pointer or
captured instruction is executed. These are target-instruction-grounded tests,
not dynamic differential execution against the captured node.

Replay checks 59 instruction facts, five RIP xrefs, two LSDA associations,
13 altered instruction-byte controls and three stored-record corruptions
(shortened FDE, omitted edge and altered relocation). Full body hashes retain
unselected bytes. LSDA action indices are retained without personality claims.

Two separate temporary builds use rustc 1.95.0, `--edition=2021 --crate-type=lib
--crate-name=fees_queue_drain --emit=obj -Copt-level=3 -Cpanic=unwind
-Ccodegen-units=1 -Ctarget-cpu=x86-64`, remapping the repository path to `/repo`.
Their entire object files are identical. The complete candidate symbol is
**99 bytes versus the target's 116: extent mismatch**. No trimming, padding,
byte transplantation or normalization is used. `comparison.json` retains
source/object/candidate hashes; the target body hash is in `observations.json`.
No raw-equal or normalized-match window is claimed or registered. Exact ABI,
release target, dependency codegen, relocations/data and whole-ELF closure remain
outside the comparison. No Cargo graph or lockfile is needed for this leaf.

## Reproduce and verification

From repository root, no arguments; replay derives all paths from its own file:

```sh
python3 -B research/work-items/RE-004-i3913-fees-ownership-block-drain/replay.py
(cd research/work-items/RE-004-i3913-fees-ownership-block-drain && sha256sum -c MANIFEST.sha256)
```

Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, rustc 1.95.0
(59807616e 2026-04-14), Linux x86-64. Initial static inspection used GNU objdump
2.42 `-d -Mintel` bounded to the listed FDEs. Replay writes only temporary
builds under ignored `work/` and removes them. It executes only authored tests;
no captured node/visor execution, networking or services are involved.
Focused replay output is retained in `offline.log`.

Remaining gaps: the rest of registry teardown, child release `0x5bc29c0`,
allocator semantics, live cross-thread ownership and complete exception
personality. The concrete next question is whether `0x5bc29c0` owns additional
queue allocations or only the per-worker reference payload. No gate requested.

Verification: `make -j2 doctor verify` and `make -j2 reproduce` passed after
branch creation; logs are `work/worker27/round9-{doctor-verify,reproduce}.log`.
The former verified 10,455 existing manifests / 75,534 entries, with one
pre-existing grandfathered row. A concurrent fetch attempt initially failed
with `shallow.lock` while the original background fetch was active; the
original fetch completed successfully without deleting or editing any lock.
The final bounded fetch succeeded at `b659f4b9e`; its new daily trial,
scale-bridge and serializer work does not overlap this helper. A focused
`git grep` of that tip's source, registered windows and README packets still
found neither new address. Full-suite/catalogue checks and shared registration
remain coordinator-owned. Final packet hash verification, replay from root
and from the packet directory, and `git diff --check` passed.

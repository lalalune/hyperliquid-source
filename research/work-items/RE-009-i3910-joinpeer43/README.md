# RE-009 · #3910 checkpoint join cleanup calls

Linux x86-64 node #115 only, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The input revision is `d4566b0aaf3c228b9e6c77965a486df9ebc61e9d`.
Static analysis only. Addresses are unrebased. Offsets are decimal unless prefixed.

**Keep both four-byte PLT32 fields masked** in the
[1,272-byte checkpoint join](../RE-009-i3910-rayon41/README.md) at
`0x2957750`. A conditional model predicts all eight held-out fields,
including six related calls. Compiler controls show why the input grouping
needed for that prediction cannot be inferred from the instruction and
unwind matches alone. No replacement, registry change or completion credit.

## What the cleanup receives

[paths.json](paths.json) records a stronger distinction between the two
receivers. [abrupt.py](abrupt.py) decodes the complete join and follows
branches, fallthrough and exceptional transfers from the actual call-site
tables. It tests dominance by removing one instruction at a time.

* The call at +1229 (field +1230) takes the original stack job at
  `rsp+0x10`. Eleven conservative exceptional predecessors can reach it,
  including a nested unwind during recovery. The 160-byte destructor can
  write 8 and 0 to fields +0x28 and +0x30 if the first word is nonzero.
  It then tests the tag at +0x58. A panic payload can require an indirect
  drop, release and unwind. This path has no general empty-result proof.
* The call at +1253 (field +1254) takes only the copied result at
  `rsp+0x118`. Every path to it passes the initial zero at `rsp+0x68`,
  the function and pointer stores, the pair comparison at +549 through
  +564 and the 144-byte memcpy at +675 from `rsp+0x10` to `rsp+0xc0`.
  The matching pair is the pending right callback and this live job.
  The only contributing unwind edges start at +825, +1008 and +1080,
  landing at +1150, +1242 and +1152. Writes before the copy preserve
  the original result. Explicit frame writes after it miss the copied
  result. The two cleanups cannot run successively within this join.
* Under the Rayon single-consumer contract, removing that pending job
  excludes its prior or concurrent execution. Hence the copied tag
  remains zero. All three compatible 137-byte destructors compare it to
  2 and take the unsigned-below return without calling the payload or
  releasing memory. Their dynamic drop paths are real for other inputs.
  The worker callback in this image can store 1 or 2. Four related join
  bodies repeat the comparison and copy, this time calling one of two
  302-byte inline helpers. Each helper advances its receiver by 0x58
  before the exceptional result drop.

The interpretation uses the pinned rayon-core 1.12.1 `src/job.rs` lines
27–65 and 89–123, and `src/join/mod.rs` lines 132–173. The pristine
file hashes are respectively
`06de0c2add2e303b6383bf11f5f0d75775c1efe6aa7bc16de3992117f1012f09`
and `7638c0fc1da1a2d2b14673c8a2e0f87d26c24232cebee26fd334bdc2caa80886`.
Assumptions include a well-formed live job and queue, unique removal,
no stale identity or illicit alias writes, ABI-compliant callees and
normal unwinder behavior. The graph treats `_Unwind_Resume` and panic
during cleanup as nonreturning. Allowing the latter to fall through at
+1236 admits a spurious bypass of memcpy. Mutations to the tag, pointer
comparison, copy, receiver, CFI, landing edge and destructor threshold
are rejected. No claim of actual scheduling or panic frequency follows.

## Joint placement test

[material.py](material.py) checks the original typed Rust graph and a
separate eight-codegen-unit build. This second build supplies all 14
roles in [bank.json](bank.json) together. At both exterior controllers,
the 164-byte function calls a 964-byte local join and two injection
roots. Their 479- and 611-byte jobs both call the same 983-byte join.
The local and injected joins agree on the queued right callback, inline
helper and recursive bridge. The bridge also points back to the
controller. These are checks on independent edges. The three recursive
bridges themselves are context, excluded from the body totals.

[predict_peer.py](predict_peer.py) uses the original root call at
`0x2b7f5b0+0x1230` and disjoint job/callback references. The join and
alignment (1,280 bytes), 8-byte index row, 84-byte FDE and 128-byte
exception-table gap are erased. Complete instruction matches using
compiler RELA masks locate the control families. Their six cleanup
words are blanked and matches repeated. Guarded reads reject access to
all eight fields. Both 0x00 and 0xcc produce the same
[forecast](forecast.json), SHA-256
`fc7238d340e83c931c75e0a1a183aa6495c8b08b4343e172ccbf9941add01067`.
This is a retrospective test. Earlier analysis exposed these addresses.
The computation uses neither previous operand observations nor registry
votes. [The frozen log](logs/freeze.log) precedes intact comparison in
this experiment.

The hypothesis assigns five separate noninterleaving input groups to
the primary join and the two relevant units of each exterior family.
A cleanup stays with its modeled caller group. A compatible candidate
has to lie after the preceding group's last anchor and before the next
group's first anchor. No minimum distance, order within a group or
single-incoming-edge requirement is used.

| Caller | Field | Inferred object | Conditional prediction and observed address |
| --- | ---: | --- | --- |
| `0x2957750` | 1230 | StackJob | `0x29e1530` |
| `0x2957750` | 1254 | JobResult cell | `0x29e6090` |
| `0x35cce20` | 965 | StackJob | `0x36ce180` |
| `0x35c63f0` | 284 | JobResult cell | `0x36d3d80` |
| `0x3b8ab50` | 946 | StackJob | `0x3cee7b0` |
| `0x544b8c0` | 965 | StackJob | `0x5621ea0` |
| `0x54477a0` | 284 | JobResult cell | `0x562a780` |
| `0x59df570` | 946 | StackJob | `0x5a3cb60` |

[comparison.json](comparison.json) checks 38 distinct FDEs spanning
16,131 bytes with 224 LSDA rows. The 30 anchors match whole instruction
schedules after compiler relocation masking and the x86 TLS relaxation.
All eight cleanup bodies additionally agree byte for byte after placing
their two deallocation references and unwind call. All 38 check CIE,
the complete normalized CFI program, LSDA and compiler extent. This
does not resolve untested data or call fields of the anchors.

A sliding signed-word census over all .text alignments tests calls,
jumps and RIP-relative operands to any interior byte, allowing 0–4
trailing immediate bytes. Of 175 candidates, eight decode to genuine
edges in indexed functions, one direct call per copy. The other 167
are incidental. Neither dynamic relocation table supplies a RELATIVE
alias. This check cannot rule out computed transfers, unindexed code,
other data encodings or linker roots. The census is downstream of the
forecast.

## Why the exact placements stay open

* [axes.json](axes.json) repeats the conditional test on FDE and LSDA
  locations for the same CIE and on regular text excluding unlikely
  sections. Each agrees on all eight. These layouts share linker inputs.
  Mixing CIE classes breaks the FDE grouping. Restricting exterior
  anchors to ordinary local bindings makes a control ambiguous. Even
  the baseline regular input order of join and two other drop anchors
  disagrees with #115. Both the order dissent and the later sensitivity
  tests are preserved separately from the frozen forecast.
* The five compatible stack bodies and three result bodies give
  `5^5 × 3^3 = 84,375` typed assignments across the eight fields.
  Even demanding a bijection leaves `5! × 3! = 720` and all 15 primary
  pairs. Combining just the first two groups admits four primary pairs.
  These counts describe operand choices inside this bank. They make no
  claim that each complete arrangement is buildable. All 26 individual
  alternatives preserve the corresponding normalized schedules and
  unwind checks. The frozen words reject all 26, plus 32 one-bit
  changes. See [controls.json](controls.json).
* [Five inspected Linux links](links.json) exhibit real sharing. In the
  two-unit baseline the exact 1,272-byte join and an unrelated 1,271-byte
  bulk join share the 137-byte helper. Two 1,278-byte twins share both
  cleanups, missing the primary schedule by six bytes. In the eight-unit
  controller link, **each pair of 983, 964 and 302-byte callers shares a
  cleanup**. The same local stack symbol occurs in two units. The result
  symbol is global hidden. On #115 the six control calls reach six
  copies. A four-unit trial produces 964-byte callers but a 129-byte
  stack helper and 310-byte inline helper. [trials.json](trials.json)
  retains all 20 builds, including the misses.
* The donor control compiles the baseline with different Rust metadata.
  With garbage collection, its otherwise unused helpers disappear.
  The neutral script and unscripted donor link compare identical.
  A diagnostic [KEEP script](logs/pin.ld) retains both unmodified input
  sections at `0x19460` and `0x194f0` with full unwind records and
  zero detected references, alongside the ordinarily used pair. No
  evidence indicates such a script in #115. This falsifies unconditional
  inference from the absence of another caller.

Thus the typed cleanup and its local behavior are much better constrained
than the physical copy identity. The addresses, displacement words,
unwind addresses and diagnostic program counters remain distinguishable.
Independent object provenance or a validated complete link layout is
still needed for either unconditional placement.

## Replay

From the repository root with the digest-pinned node, Python 3.12.14,
pyelftools 0.33, Capstone 5.0.7 and NumPy 2.4.4, run

```sh
d=research/work-items/RE-009-i3910-joinpeer43
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B "$d/verify.py"
```

For a fresh compiler check use x86-64 Linux, Rust 1.95.0, the default
bundled LLD 22.1.2, GNU cc and nm, and the locked archives in the
offline Cargo cache. Use an absent scratch path.

```sh
d=research/work-items/RE-009-i3910-joinpeer43
t="$PWD/work/checkpoint-join-control"
nice -n 17 bash "$d/rebuild.sh" "$t"
python3 -B "$d/material.py" "$t"
python3 -B "$d/inspect_links.py" "$t"
python3 -B "$d/axes.py" "$t"
```

The build uses the pinned prior probe and actual Storage root modules.
All source variants, including inlining changes to private dependency
copies, are code generation experiments. The test allocator adapter
maps the supplied C prefixes for linking. No allocator equivalence is
inferred. Upstream notices appear in [NOTICES](NOTICES).
[INPUTS.sha256](INPUTS.sha256) and [BUILD.sha256](BUILD.sha256) identify
the imported evidence and sources. The initial link passed direct ld
options to cc and failed. [Its diagnostic](logs/direct-failure.log)
is retained. Setting the linker flavor to gcc fixed the invocation.

Boat 09 ran one low-priority CPU offline. The original
[replay](logs/work-replay.log) and a second [fresh build](logs/rerun.log)
with [independent inspection](logs/rerun-replay.log) agree on the
original ten typed sections, all 14 new roles, section profiles, trial
schedules and five reference graphs. Whole link hashes differ across
scratch paths. The compiler comparison allows consistent path-dependent
Rust labels, and the link comparison tests role counts, call patterns,
CFI, exception sites and retention. No generated model or captured node
was run. [Static replay output](logs/replay.log) records the target checks.

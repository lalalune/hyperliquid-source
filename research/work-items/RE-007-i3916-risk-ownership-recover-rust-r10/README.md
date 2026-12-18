# RE-007 #3916: independent Rust panic-recovery function and unwind comparison

Component: risk / mark-collection dependency ownership. Target: Linux x86-64
hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline: `b659f4b9efc79b7f76fd80ae79360d08b696bdea` (coordinator/w10).
New packet only; no source-tree, registry, prior-packet or gate changes.

## Gap and snapshot drift

The prior worker commit `9b4fe1f2fb0ecf7e9503fef1030f5caa2cb77525` resolved the
join's panic-recovery ownership but explicitly left Rust reconstruction open.
Its packet is absent from this coordinator snapshot. `prior-helper.json`
preserves the original helper record and selected references from that commit,
without changing its addresses, hashes, raw LSDA or negative results. Replay
checks the actual target against that record; no binary drift was found.
The former packet/commit is not rewritten or claimed as new work.

The available packet READMEs have no other `5bc0aa0`/`5bc0b3f` hit. Relevant
worker-dispatch, fold-unwind and pending-job-drop packets establish the calling
context, but do not implement this helper. The #115 seed catalogue has no
inferred address seeds. The current registry still has three mark-collect
extent mismatches at `0x24e5d00`, `0x29f9d30`, `0x2951bf0` and no helper row.
No fetch/pull or network operation was performed.

The new increment is a complete, independently authored Rust recovery function
with owned payload cleanup, actual offline compilation, boundary tests and a
full-extent comparison. Original ownership observations are prerequisites,
not newly claimed discoveries. The helper is dependency-role code associated
with the risk task, not newly recovered first-party risk arithmetic.

## Implementation and evidence

All target coordinates are original ELF VAs. Complete target FDE:
`[0x5bc0aa0,0x5bc0b3f)`, 159 bytes, 47 instructions; FDE record `0x13c6bac`,
LSDA `0x3fbbe8`. Join call `0x295218d` resolves through RELATIVE slot
`0x64e6cb8` to this helper. Replay validates full decode, intra-function branch
boundaries, FDE/LSDA, six selected call references and symbol-zero RELATIVE
relocations. `comparison.tsv` contains only the small complete helper and its
compiled candidate/helper, with original bytes. `comparison.json` retains
full hashes, emitted bytes, relocations, FDE sizes and LSDA call ownership.

`recover.rs` is new MIT Rust authored from instruction observations, with no
copied inferred source. It receives worker, latch and a two-pointer owned
payload. State at latch +8 equal to 3 bypasses waiting; otherwise waiting
receives worker and that exact state address. Resume consumes the original
payload. If waiting unwinds, the payload's optional destructor runs, then its
nonzero allocation is released; unwinding resumes with the new exception.
An allocation guard releases storage even if the destructor itself unwinds.
During recovery cleanup, that second unwind invokes Rust's abort cleanup.

Metadata slots are optional destructor, size, alignment. Release flags are
`trailing_zeros(alignment)` when unsigned alignment > size or alignment >=17,
otherwise zero. Zero size skips release. These are observed operands, not a
license to supply invalid metadata or a reconstruction of the allocator.
The foreign Rust wait/resume declarations and C sized-free declaration are
explicit ABI assumptions consistent with observed argument registers and
unwind behavior. Their implementations remain unresolved.

### Actual complete-body comparison

| Body | Target bytes | Candidate bytes |
|---|---:|---:|
| Recovery function | 159 | 131 |
| Separate candidate allocation-drop helper | no separate body in this target cleanup | 48 |

Both emitted candidate functions have FDE extents matching their ELF symbol
sizes. Two fresh object builds are byte-identical. There is **no raw or
normalized identity claim**: the extents differ, no padding/truncation is used,
and no relocation masks or aligned-byte percentage are supplied.

The candidate puts wait before resume and reverses the completion branch;
target puts resume first and jumps back after wait. Candidate cleanup initializes
ecx to 64 before tzcnt because its integer alignment type admits zero; valid
payload alignments must be nonzero. The target omits that initialization.
The candidate reverses the two equivalent unsigned flag comparisons. Its
second cleanup calls a separate 48-byte allocation helper where the target
inlines allocation release. All differences and unresolved external relocation
symbols are retained. The 48-byte helper is not hidden from the comparison.

Source wait call +0x19 has cleanup +0x2b, action 0; resume +0x25 has no local
landing. Dynamic destructor +0x39 has landing +0x72, action 1 (filter -1,
empty specification). Target counterparts are `0x5bc0ac5 -> 0x5bc0acd`,
`0x5bc0abb -> none`, `0x5bc0adb -> 0x5bc0b0f`, respectively. Both LSDAs
have four rows, but their protected extents differ. This checks bounded
cleanup structure, not the internals of wait/resume/free or payload vtables.

## Replay and controls

From repository root, no arguments required:

```sh
python3 research/work-items/RE-007-i3916-risk-ownership-recover-rust-r10/replay.py
sha256sum -c research/work-items/RE-007-i3916-risk-ownership-recover-rust-r10/MANIFEST.sha256
```

Replay authenticates #115 and compiles only authored Rust under ignored
`work/worker23-r10/`, sequentially (one compiler at a time). No Cargo packages
or network are needed. Rustc 1.95.0 (59807616e), edition 2021, opt-level 3,
panic=unwind, library object emission; exact flags in replay/JSON. Python 3.12.3,
Capstone 5.0.7, pyelftools 0.33; initial disassembly used GNU objdump 2.42
Intel syntax. Existing MIT target reader is imported and hashed. `--write`
regenerates this packet's comparison files only. Default replay checks them.

Four Rust tests include six raw latch states (0,1,2,3,4,usize::MAX), twelve
size/alignment/optional-destructor combinations, original-payload transfer,
replacement-exception propagation, and destructor-unwind release exactly once.
The double-unwind test is separately run in an authored subprocess and must
terminate with SIGABRT and Rust's cleanup diagnostic; core dumps are disabled.
Mock destructor/free callbacks only record events on synthetic fixtures. They
do not dereference or release the fixture pointer; these tests do not validate
a concrete payload allocator. No captured target instruction is executed.

Six separately compiled corruptions must fail the tests: wrong completed state,
missing wait, wrong state address, missing destructor, inverted allocation-size
guard and discarded alignment flags. Fourteen static controls reject non-FDE
start, truncated decode/LSDA, wrong LSDA encoding, missing landing and nine
changed instruction operands. Source and target LSDA call associations are
checked independently. Raw results are in `offline.log`.

Initial replay rejected an overstrict LSDA action-table assertion: the actual
negative-filter bytes are followed by alignment padding before the exception
specification. The checker now separately checks action bytes, zero padding
and the empty specification, retaining the original raw bytes.

## Verification and remaining gaps

`make -j2 doctor verify > work/worker23-doctor-verify.log 2>&1`:
doctor reports analysis ready / exact rebuild not ready. Artifact signatures
and 39 imported files/pins pass. **Verify fails** at the existing packet digest
for `src/clearinghouse/src/margin_tiers.rs`. This unrelated baseline failure was
not bypassed or repaired; the final verify has the same failure.

No-argument replay, original mark-collect verifier, this packet's manifest and
`git diff --check` pass. Full-suite/catalogue validation belongs to the
coordinator. No inventory/literal interpretation was changed; `make reproduce`
is not applicable to this function/LSDA comparison.

Atomic Relaxed is an implementation choice; an x86 load alone cannot distinguish
Relaxed from Acquire. Concurrency, legal latch-state transitions, concrete
payload types, global allocator, wait/resume internals, exact dependency version
and integrated behavior remain open. Direct destructor-unwind tests cover
allocation cleanup; they do not make double-unwind recovery possible.
The Rust ABI bindings are not integrated into a node or proven whole-program
compatible. All three registered extent mismatches remain unchanged. No gate
or byte-coverage credit is requested. Next: constrain metadata alignment and
cleanup code generation using real allocator/dependency bindings, while retaining
complete function/helper extents and these ownership tests.

# RE-001 #11391 / #3929: SLP exclusion test for the risk tree clone

Component allocation: risk; the actual clone algorithm is published Rust
standard-library code instantiated with an independently authored opaque row.
Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
New packet only; MIT source, no external crates, shared changes, coverage credit,
completion claim or acceptance gate. This is a **negative configuration result**.

## Result

Disabling SLP vectorization alone does not explain the unmatched complete risk
clone at ELF VA `0x3921d90..0x392219d`. With the same source and rustc 1.95.0
recipe, `-Cno-vectorize-slp` changes the arithmetic calibration but leaves every
emitted holdout function's raw bytes and relocation records exactly unchanged.
The 985-byte candidate does not match the 1,037-byte target under either regime.
No bytes are masked, patched, padded or truncated. This rules out this single
flag as a fix **for this source and object-build recipe**, not node-wide SLP
settings, LTO, original source types or optimization provenance.

| Complete body | SLP default | SLP disabled | Target match |
|---|---|---|---|
| synthetic two-lane wrapping-add calibration | 20 B, `paddq` | 25 B, scalar adds | not target code |
| recursive tree clone holdout | 985 B | 985 B, identical | neither; target 1,037 B |

The target's leaf loop copies three scalar words and one byte per 32-byte value.
Its recursive loop similarly preserves scalar words across recursive calls.
The controlled experiment tests whether an optimization switch can account for
this difference. The unchanged negative result makes a source-representation,
allocator or broader compilation-context investigation the next step; it does
not establish which of those is responsible.

## Selection and provenance

Base HEAD was `6f6fc2e70fe9a4560230345cdf33b20fc998c7c9`. The checkout contained
an older untracked worker packet, so the current branch was retained unchanged.
The supplied coordinator snapshot was inspected without fetch, pull or sync.
`selection.json` records both exact commits and zero overlap with the selected
FDE in each root registry plus every declared shard. It also records the base
hashes and clean tracked status of the two coordinator-owned source files.
Those files, previous packets and all shared sources remain untouched.

The existing `RE-007-i3916-risk-rebuild-owned-tiers` packet supplies the ownership
lead and an earlier 982-byte unmatched clone using integrated types, ThinLTO
and jemalloc. That prior comparison is preserved as a focused record in
`selection.json`; it is not a baseline for attributing a size change to SLP.
Our comparison is only the controlled 985/985 pair. The earlier ownership
findings and previous worker AVX, unwind and cold-inlining experiments are
not repeated or claimed as new. No source dependency on those packets exists.
No existing registered file was modified; this new probe has no shared source
or Cargo dependency to repin. No historical Git object is needed for replay.

All addresses are original ELF virtual addresses. Every replay hashes the full
artifact, validates the complete 1,037-byte FDE and the parent 353-byte FDE,
and decodes every byte of the selected target body. It checks the parent call
at `0x38b4d2c` and recursive calls at `0x3921dc2` and `0x3921eaf`, each targeting
`0x3921d90`. The ownership attribution is the established margin-table parent,
not address adjacency. The target node layout includes parent at +0x160,
keys at +0x168, count at +0x1c2 and children at +0x1c8, with allocations of
456-byte leaves and 552-byte internal nodes. These are target observations;
private type names and economic meanings of the opaque words remain unknown.

`observations.json` contains complete target bytes/disassembly, all target
RIP-relative operands and their RELATIVE relocation addends where present,
complete candidate function bytes/disassembly and every text relocation.
Source extents are compiler ELF symbol sizes, not cropped comparisons.
The target extent comes from `.eh_frame`, not an unwind-start gap.
Allocator/panic/drop calls, data operands, ABI, linked unwind metadata and
whole-ELF equivalence remain open. Candidate allocation uses standard Rust
allocator shims; it does not reproduce the target's jemalloc binding.

## Holdout discipline and source

`prediction.txt` was written after the synthetic calibration pair and before
compiling `probe.rs`. The pair changes only SLP enablement. Neither flag nor
row representation was tuned after observing the holdout. The address and
copy layout had already been inspected; this is a configuration holdout,
not blind source recovery. The initial calibration used rustc defaults for
CGU/overflow/unwind; the retained replay uses the explicitly fixed common
flags for both calibration and holdout and reproduces its 20/25-byte distinction.
There were no additional holdout source variants except the deliberate wrong
clone used to validate the test oracle.

The new `Row` is a `repr(C)` 32-byte layout with two opaque u64 words, another
u64 at +16 and a NonZeroU8 at +24. Its safe Clone implementation copies the
fields and instantiates the installed standard library's BTreeMap clone.
This models observed copy operations, not recovered domain types or validation
logic. The source is independent MIT; the installed standard library retains
its MIT/Apache-2.0 licensing. No unlicensed pseudocode or machine-code payload
is incorporated into executable source.

## Replay and controls

From repository root, with installed Rust 1.95.0, Python, pyelftools and Capstone:

```sh
python3 -B research/work-items/RE-001-i11391-w16n23-risk-slp/replay.py
(cd research/work-items/RE-001-i11391-w16n23-risk-slp && sha256sum -c MANIFEST.sha256)
```

No required arguments, downloads, registry access or target execution. Common
flags are edition2021, opt3, overflow checks enabled, CGU1 and panic unwind;
SLP disabled adds only `-Cno-vectorize-slp`. Object builds do not perform LTO
or link a node. `replay.py` contains exact rustc commands and path remapping;
`tools.json` records rustc/LLVM, binutils, Python and parser versions. Temporary
objects/tests are created in private directories inside this packet and removed.
Only newly compiled independent test executables run. No captured artifact is
executed or emulated.

Each mode is built twice. Python compares full raw body bytes and relocation
records, independently of crate hashes. The calibration verifies the expected
presence/absence of `paddq`. The holdout is compared in full with no normalization;
its unequal extent remains a failure, not a partial match.

Two tests pass under each mode: layout and arithmetic boundaries, and clone
order/value/ownership checks. Tree inputs cover empty/singleton, sizes around
the observed eleven-key node limit, multi-level trees through 1,024 ordinary
keys plus the maximum u64 key, NonZeroU8 endpoints 1/255, opaque maximum words,
and source mutation/drop after cloning. Zero NonZeroU8 construction is rejected.
A deliberate source mutation replacing the deduction with zero fails the same
clone test (exit 101). This is an independent test of copied values, not target
execution. Malformed internal BTreeMap pointers and allocator failure execution
are excluded; valid owned Rust maps are the input precondition.

Full equality positive controls reject all 16,176 single-bit corruptions across
the candidate and target bodies per regime, shorter/longer extents and a shifted
target window. These validate raw equality/evidence fidelity; they do not turn
the negative target comparison into equivalence. Separately, all 120 single-bit
corruptions of the three call instructions fail the destination/opcode checks,
independent of the full-artifact digest guard.

The root replay and two isolated absolute-path replays check exact saved raw
function bytes and relocation records. Each isolated root contains only this
packet's five replay inputs and the authenticated artifact at its usual relative
path. `path-check.json` records the procedure and `path-1.log`/`path-2.log` retain
outputs. To repeat, copy calibration.rs, probe.rs, tests.rs, replay.py and
observations.json to the same relative packet path in two fresh roots of
different absolute lengths, copy/hardlink the target to artifacts/node/115/hl-node,
and invoke replay.py from each root. No shared crate or earlier packet is needed.

## Validation and limits

`make doctor verify` passed before work; doctor reports analysis ready and exact
rebuild not ready. `make reproduce` passed (retained log), as did root replay,
two isolated replays, packet-manifest verification and `git diff --check`.
Final `make doctor verify` passed. `make catalogue-check` failed with
`Stale catalogue: research/catalogue/byte-coverage.json; run make catalogue`.
The combined command exited 2; checks.log retains the failure. The catalogue
file is byte-identical to HEAD, and no registry or shared source was edited.
No catalogue regeneration was attempted because shared edits are excluded.
This check remains failed, not waived or represented as passing.
No unsharded full test suite was run, per coordinator instructions.

The requested paired experiment and uncovered holdout are complete, with a
negative result retained. No complete target function has been recovered by
this packet. Next investigate the actual opaque prefix types and allocator
integration while retaining the full 1,037-byte comparison and its cleanup tails.

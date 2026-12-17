# RE-008 #3926: full-length execution-history member projection

Component: consensus. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source/reference base: `b659f4b9e` (coordinator/w10). Independent MIT Rust.
Static ELF inspection and execution of authored Rust tests only; no captured
code execution, emulation, network, signing or gate changes.

## Missing implementation and overlap

The registered owned crate `src/node115-execution-order` previously exposed only
`short_history_signers`, rejecting 21 or more inputs even when all inputs map
to one key. The new `signer_lookup::history_signers` recovers the logical result
for every input slice length: resolve each input once, sort lexicographically,
and coalesce equals. It keeps the old explicitly short API and its behavior.
Errors from physical fixture lookup propagate without publishing a prefix.

Inspected the component record, seed/question catalogues, signer-lookup and
member-sort packets, collections census, core-sort-link and quicksort-siblings.
There are no inferred address seeds. The scratch policy and complete drift
compiler witness already exist; neither is claimed as new. The missing result
was a callable full-length projection, not another sorter audit. This packet
supersedes the old signer-lookup packet's *implementation scope restriction*,
not its retained target observations or former source hashes. Prior evidence
is unchanged. Its manifest pins the old signer_lookup.rs; coordinator-managed
source-binding renewal is needed for that historical manifest after this edit.

## Original evidence and inference

`observations.json` is a fresh compact export from the authenticated ELF. All
addresses use original ELF VAs. The producer's actual FDE is
0x451f060..0x451f264 (516 bytes). Replay decodes the complete range and checks
all local branch destinations. It retains the body hash, selected instruction
bytes, CFG edges and complete producer call list; no broad dumps are copied.

The source traversal/lookup call is 0x451f0f5 -> 0x37bf830; the final coalescing
builder call is 0x451f187 -> 0x3595c90. At 0x451f1d5 the collected input count
is compared with 21, and 0x451f1d9 branches to 0x451f215 for unsigned >=21.
The short branch calls 0x436ebb0. At 0x451f220 the RIP-relative call uses
0x64e9420, R_X86_64_RELATIVE addend 0x36fe7d0. The direct call at 0x36fe890
reaches 0x3e33fd0. The existing core-sort-link compiler witness for the latter
is rechecked against its full actual 1,763-byte FDE and target digest. This
is reuse of previously proved dependency bytes, with zero new identity credit.

Replay also freshly checks all retained signer-lookup target observations
against its existing static checker. The prior signer-lookup packet establishes twenty-byte comparison/coalescing,
lookup-miss fallback, single-pass remapping, and independence from the weight
map. The new API composes those established semantics through the long branch.
It assumes structurally ordered signer fixtures and already-extracted source
keys, just like the existing short API. It does not validate unvisited tree
nodes or the source key tree. Malformed-fixture errors are safe reconstruction
policy, not assertions about native corrupt-memory behavior.

## Compiler comparison and controls

Replay builds the entire owned Rust library twice using pinned rustc 1.95.0,
`--edition=2021 --crate-type=lib --crate-name=node115_execution_order
-C opt-level=3 -C overflow-checks=yes --emit=obj`. The objects are identical.
The complete new function is **950 bytes versus the producer's 516 bytes**:
**0/1 raw-equal functions, extent mismatch, no normalization masks**. The
logical API has a different return representation and validation contract;
this negative comparison explicitly prevents native ABI/identity credit.
No target bytes are transplanted into source or generated objects.

All eleven source relocation records retain symbol, offset, type and addend.
They include lookup, sort, allocation and unwind dependencies. Target call
bindings and source symbols do not establish a one-to-one helper identity;
native allocation, cleanup, tree construction, LSDA and descriptor return
remain open. Existing drift raw equality is not whole helper closure.

Four new integration tests cover input lengths 0/1/2/19/20/21/22/63/64/65,
203/204/205/256/257/409/410/799/800/801/4096; four physical ring heads;
misses, reordered and colliding mappings, one-step rather than recursive
lookup; unsigned differences in all twenty bytes; 1,024 equal inputs;
internal tree separator hits and both child paths. An independent BTreeMap
lookup plus BTreeSet insertion oracle supplies expected logical results.
They also check invalid ring bounds, truncated and overfull nodes, missing
children, cycles, and a valid prefix followed by a corrupt lookup. Existing
short API rejection above twenty is retained as a before/after control.
Static controls mutate each of five instruction facts without relying on the
whole-file digest, and reject truncated/corrupt retained compiler witness bytes.
They are static pin controls, not native execution equivalence.

## Replay and results

From repository root, no arguments or downloads:

```sh
bash research/work-items/RE-008-i3926-consensus-rebuild-full-members/replay.sh
```

Requires Python 3, Capstone, pyelftools, cached Rust 1.95.0. Replay checks the
manifest, runs static checks under normal Python and `-O`, runs all owned crate
tests in debug and release, then Clippy with warnings denied. Cargo is offline,
locked and limited to two jobs. Builds/reports go under ignored work/ or the
crate's existing target directory. Manifest paths are relative to this packet.
`offline.log` records 28 passing tests in each of debug and release, Clippy,
and both static replay modes; `verification.txt` records repository
validation and initial author-check failures. The first scratch-edge check had
an incorrectly hand-entered displacement; it was replaced with decoded call
target validation. Initial empty-snapshot comparison failed as expected during
authoring; retained observations now compare without record/update mode.

`make doctor` passed. Baseline and final `make verify` failed on a pre-existing packet
hash mismatch for `src/clearinghouse/src/margin_tiers.rs`; it is not fixed or
suppressed here. Full suite/catalogue remain coordinator-owned. No inventory
or literal analysis changes, no reproduce claim, and no completion gate claim.
Next: recover the native owned tree-return representation and allocation/drop
closure before connecting this logical projection to full producer ABI identity.

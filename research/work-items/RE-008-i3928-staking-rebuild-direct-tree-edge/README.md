# RE-008 #3928: direct epoch caller-to-tree-iterator comparison

Component: staking. Sole target Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference: `b659f4b9efc79b7f76fd80ae79360d08b696bdea` (coordinator/w10).
All target addresses are link-time ELF VAs, end-exclusive. Independently
modified MIT compiler probe; Rust alloc/core retain their upstream licenses.

## New proof and overlap

The prior epoch-search closure had a matching 838-byte caller, but called a
five-byte `tree_step` wrapper. The tree-callee-data packet matched the 553-byte
iterator while its same-build caller was 822 bytes. Neither established a
matching caller directly bound to a matching tree iterator in one build.

This packet establishes that pair. Its only source changes are made to the
existing independently authored probe in ignored work/: invoke `rows.next()`
directly in the Large arm, preserve the borrowed epoch-search ABI through an
exported function-pointer static, and prevent inlining of the search wrapper.
The documented LLVM inline threshold of 75 prevents the tree step from being
inlined while allowing the epoch B-tree lookup to inline. It is an experimental
build setting, **not recovered original build provenance**. Two codegen units,
sequential builds, no new crate/dependencies, no linker placement tricks.

Reviewed the staking component paths, empty seed-candidates catalogue, prior
epoch-search/tree-callee/native-signer packets and existing retirement work.
The source and tree windows already have comparison records; the new result
is the actual direct compiler edge, not new byte coverage or a new semantic
finding about BTreeMap. No shared registry, prior packet or gate is modified.
The probe's unused `tree_step` remains for the prior boundary tests and
`keep_contracts`; the measured caller's relocation does not name it.

## Reproduce

At repository root, offline on Linux x86-64 with installed rustc 1.95.0,
Python, Capstone and pyelftools:

```sh
python3 -B research/work-items/RE-008-i3928-staking-rebuild-direct-tree-edge/replay.py
cmp research/work-items/RE-008-i3928-staking-rebuild-direct-tree-edge/comparison.json work/worker36-direct-tree-edge/comparison.json
cmp research/work-items/RE-008-i3928-staking-rebuild-direct-tree-edge/original.tsv work/worker36-direct-tree-edge/original.tsv
sha256sum -c research/work-items/RE-008-i3928-staking-rebuild-direct-tree-edge/MANIFEST.sha256
```

Replay selects the already installed toolchain with RUSTUP_TOOLCHAIN=1.95.0;
it does not install anything. It has no required arguments. It reads and
authenticates the complete captured ELF, compiles ordinary Rust twice and
runs only authored Rust tests. No target execution, emulation or networking.
Generated source, objects and detailed test failures remain in ignored work/.
`comparison.json` retains input hashes, compiler flags/version, complete
unmodified compiler bodies, actual object relocation records and CFG edges.
`original.tsv` contains compact original call/data instruction excerpts.

## Observations and exact comparison

* Caller FDE `0x36c8430..0x36c8776`, 838 bytes: all 826 nonrelocation bytes
  match. The only masks are its three actual PLT32/-4 fields at offsets
  190, 580 and 679. Every original call opcode and destination is checked.
* Original call `0x36c8673` targets `0x37c5530`. The source relocation at
  +580 names the **same build's actual Iter::next definition**, not a wrapper,
  callback, independently mined body or placeholder.
* Iterator FDE `0x37c5530..0x37c5759`, 553 bytes: all 537 nonrelocation bytes
  match. Masks are exactly the four actual fields at 526, 532, 541 and 547.
  Two PC32/-4 references resolve to Location objects `0x646ebd8` and
  `0x646aa60`. Their 24-byte layouts and 95-byte filename slices agree;
  their compiler R_X86_64_64/0 pointer relocations are checked against the
  target RELATIVE records. Two GOTPCREL/-4 calls resolve to `0x64df830`,
  whose dynamic relocation points to `0x1680c10`. Panic implementation remains
  outside this increment.
* Both complete original FDEs decode without gaps, and every direct branch
  lands at an internal decoded instruction boundary. No body trimming/padding.
* Search call `0x36c84ed` still resolves to `0x4551810`, but this same-build
  source search is **285 bytes versus 283**. It has no object relocations;
  no aligned score or identity is claimed for it. The older raw-equal search
  result does not transfer to this candidate. Error-drop call `0x36c86d6`
  targets `0x36dae30`; the source's opaque 11-byte placeholder does not close
  that 842-byte function.

## Positive, boundary and corruption controls

Two full builds produce identical records. Four Rust tests pass: inherited
4,794 duplicate/wrapped search cases, 18,900 caller cases and 76,528 tree
pointer/value comparisons, plus **5,266 direct Large-arm checks over 56
schedules**. The latter test covers lengths 0/1/2/10/11/12/13/31/32/63/64/65/
255/1024, forward/reverse insertion, deletions, exact traversal order, original
key/value pointer identity and repeated exhausted calls. Fixtures are synthetic
owned containers; no malformed native pointers are executed.

The comparator rejects 1,363 individual nonrelocation byte changes, seven
redirected target operands, seven wrong object addends, eight Location field/
filename changes, and a caller edge relabeled as the old wrapper. A separately
compiled backward-arm mutation fails both the actual edge comparator and the
new ordered Rust test (exit 101). Initially this mutation survived the old
boolean caller tests because membership OR is order-independent; the new
ordered-arm test addresses that concrete blind spot. It is not a claim that
traversal order changes the boolean membership result.

## Prior-result drift and unsuccessful probes

The coordinator snapshot lacks commit `131d096a7839c9feddf691cb591677c6b94356dc`'s
retirement module/packet. Its unchanged authored files were extracted from Git
into ignored work/, preserving the committed original evidence. The first
replay stopped at the compiler-version assertion. With the installed 1.95.0
selected explicitly, the replay passed and every prior result field matched,
except the intentionally relocated source input path; original.tsv was identical.
No source/byte drift was found and no duplicate retirement work is committed.

Direct-tree source alone produced a 1,088-byte caller. Threshold 0/25/50
produced 708 bytes, 75/100/150 produced 822 bytes before preserving the search
ABI. The 822-byte form passes the key by value; the original uses a stack
reference. The exported SEARCH_ABI static has a real R_X86_64_64 relocation
to the retained search definition and prevents that argument promotion.
These observations motivate the final candidate, not a claim that the original
node used this static or these settings. The final candidate preserves the
search extent mismatch honestly.

## Validation and limitations

Exact commands/status are in validation.txt; original Rust output is offline.log.
`make doctor` passes. Repository `make verify` fails on an unrelated existing
packet digest for `src/clearinghouse/src/margin_tiers.rs`; it is not bypassed or
repaired here. Full suite/catalogue remain assigned to the coordinator. No new
inventory/literal interpretation, so make reproduce is not required.

Assume valid owned sorted containers and normal allocation. Native corrupt
memory, allocator failure, full unwind/LSDA equivalence, panic implementation,
linker placement, runtime integration and whole-ELF identity remain unproved.
The caller is compared with its actual three call fields qualified separately;
this does not mean all three callees are closed. No full-path or full-component
identity, new coverage, or gate change is requested. Next close the 285/283
search discrepancy in this same build and replace the diagnostic placeholder
with the established source-built destructor while retaining the caller match.

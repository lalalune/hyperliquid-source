# RE-001 · #3914 · Consensus vote insertion, Linux node #115

Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component l1-shared per the [inventory](../RE-001-node115-l1-shared-binary-inventory/inventory.tsv).

## Matched caller

At 0x28b1ab0..0x28b2f10 the paired-map build reproduces the full
5,216-byte function, with 1,062 instructions and 39 calls. Two clean
Rust 1.95.0 builds agree. Of 5,216 bytes, 5,051 already agree before
placement and all 5,044 outside 43 compiler fields agree. Filling those
fields from measured #115 destinations yields 5,216/5,216. This is
target-assisted placement. It does not establish an independent link.

[build.py](build.py) keeps the owned and borrowed claim from the
5,166-byte experiment below. Two source changes close its differences:

1. Destructure the optional winner and use Option::replace to retain it.
   That build reproduces the function length, signer tests and alignment.
   It still advances r14 before the shift and store at +0x8ac.
2. Borrow both maps as a pair before matching the signer. This moves the
   increment after the store. The [control](replace.bin) and the
   [new Rust section](paired.bin) differ only in the 14 bytes at
   +0x8ac..+0x8ba. The verifier checks the instruction order in both.
   Neither the branches nor the padding are edited.

[matched.json](matched.json) records compiler fields and the measured
destinations in the same order. The [two-address audit](../RE-001-i3914-vote-tracker-28b1ab0/verify.py)
checks all 39 call forms, 25 distinct destinations and GOT roles.
All call offsets now agree. The four PC32 references agree on Rust
source basename, line and column (accum.rs 204:1, filter.rs 243:17
and map.rs 306:46 twice). The 97-byte LSDA, call sites, CIE,
personality, types and range agree. The 68-byte CFA programs agree
in full, including terminal padding.

## Direct helpers in the same build

Fourteen of 18 non-PLT direct helpers match outside their own fields.
Three source choices reproduce additional helpers without changing the
5,216 caller bytes, even before placement.

* The history collector at 0x234ab40 (834 bytes) uses the upstream
  L1Map iterator without an inline hint on next. The two tree steps
  remain out of line as in the caller.
* The address map insertion at 0x2dc4720 (1,479 bytes) uses the by-value
  closure, early return and shared bounds check of the
  [map insertion probe](../RE-001-node115-alt-l1map-insert/README.md).
* The quorum wrapper at 0x28aa050 (798 bytes) uses a shared key-set
  collector and retains two iterator consumers from the
  [quorum probe](../RE-008-node115-vote-quorum-variants/README.md).
  Its roster predicate remains a stand-in in the base crate, reached
  through the GOT. Matching the wrapper does not verify that predicate.

The remaining differences are the two iterators at 0x2385d50 and
0x238db80 (502 vs 534 and 523 vs 555 bytes) and the two default
insertions at 0x24214d0 and 0x24231d0 (430 vs 427 and 335 vs 388).
Every helper comparison uses its complete compiler body. The layout,
source expressions and compiler choices are hypotheses. These helpers
already have registrations. No additional helper credit or gate change.

## Four typed helpers in separate builds

The [primary comparison](matched.json) still has 14/18 matching direct
helpers. The four other bodies can be reproduced with the same round
and claim types under two additional compiler configurations. These
windows already have registrations using layout representatives.
This checks the concrete probe types without registering duplicates.

| Node #115 FDE start | Method | Bytes | Equal outside fields |
| --- | --- | ---: | ---: |
| 0x2385d50 | Round iterator next | 534 | 518/518 |
| 0x238db80 | Claim iterator next | 555 | 539/539 |
| 0x24231d0 | Round entry or_default | 388 | 368/368 |
| 0x24214d0 | Claim entry or_default | 427 | 407/407 |

The [supplement](supplement.json) records complete object bodies and
fields. All four ranges, CFA programs, normalized CIEs, personalities,
exception tables, type lists and call sites agree. Each name is compared
to the symbol at its primary call. Only crate disambiguators for base and
signature_pair_probe may differ for the standalone library.

* **Iterators.** Keep the paired source and both iterator overrides, but
  use four codegen units. Both names recur unchanged in the new caller.
  Its 6,949 bytes differ from the 5,216-byte target. The two 32-byte
  iterator shortfalls disappear. Both panic paths in each iterator
  name navigate.rs at 534:47 and 161:36 and use the unwrap_failed slot.
* **Defaults.** Use the paired tracker types with the original sibling
  base map, before the map-insertion substitutions. Replace main with
  [typed entry references](entry.rs), keeping an additional consumer of
  vacant insertion as in the [entry census](../RE-012-node115-wave20-fp-base-node-forks-census/README.md).
  Build a library object with one codegen unit, PIE relocation model
  and LTO off. Both functions call tree insert_entry and deque insert_mut.
  The target addresses start FDEs. Their bodies are not claimed here.
  The bounds message and expect_failed slot agree. The source location
  differs: lib.rs 172:63 in the probe versus entry.rs 64:17 in #115.

The 18 four-byte fields are excluded from the fixed-byte count. Neither
the original build flags nor a single build matching all helpers has
been established. No coverage or gate change.

## Earlier controls

[build.py](build.py) specializes the [digest insertion probe](../RE-001-i3914-digest-vote-pair-115/README.md)
using the opaque claim tuple from [round pruning](../RE-001-i3914-round-prune-115/README.md).
Both signer keys are 20-byte addresses. The first membership check uses
an L1Map. The roster's quorum predicate is a stand-in to preserve a call
boundary. Refer to the [behavior packet](../RE-008-node115-vote-signature-tracker/README.md)
for decisions. No signing or stake calculation is reproduced here.

| Function | Bytes | Instructions | Calls |
| --- | ---: | ---: | ---: |
| 0x28b1ab0..0x28b2f10 | 5,216 | 1,062 | 39 |
| Rust section a537b870 | 5,250 | 1,065 | 39 |

The compiler symbol retains the sibling driver's name. The first build
identifies the two tree iterators. Two clean builds with these iterators
outlined must agree. This earlier caller differs in claim staging and loop
layout. It receives no aligned comparison, byte credit or gate change.
[records.json](records.json) pairs calls in instruction order, checks
operand forms and identifies repeated targets. This is a correspondence
hypothesis, not an assertion that the callees or runtime effects all match.

## Helper placement

* The paired searches at +0x5f0 and +0x60d recur at +0xd7e and +0xd90.
  Their compiler bodies match the previous [tree and ring searches](../RE-002-node115-btree-search-keys/README.md).
  One loads the memcmp pointer into rbx. The other calls through its slot
  five times. Resolving the unique ELF GLOB_DAT slot gives 317/317 at
  0x1d655e0 and 775/775 at 0x24cce40, gains of 4 and 20 bytes.
* The call at +0x1340 reaches 0x234ab40. Reuse the [existing Rust collector](../RE-002-node115-dep-recovery-map-writers/README.md)
  with stand-in row types. Its two tree steps use the round iterator from
  the caller at +0x765. The remaining six destinations come from the placed
  digest history collector at 0x2376960. This cross-copy placement depends
  on linked evidence. It yields 834/834, a gain of 30 bytes.

The three comparisons retain their previous candidates. Only rust-alloc
gains matching bytes. Neither node nor probe is executed.

## Where the 34 bytes differ

[cleanup.json](cleanup.json) pairs the 39 calls by order. For each return
address minus one, the verifier finds the covering exception-table entry.
The two bodies have the same grouping by landing pad and action, keeping
a missing entry distinct from a zero pad. There are 12 nonzero pads per
body. This compares grouping only. Neither the complete unwind record
nor the caller matches.

* The lowest pad is +0x140f in the node and +0x1429 in Rust, a 26-byte
  difference accumulated before cleanup. This does not localize it to
  one instruction.
* The node jumps from +0x1434 to +0x143a. Rust uses +0x144e..+0x1458
  to save rax in r14, reload rbx from the stack, and jump to +0x145f.
  The two sequences occupy two and ten bytes. The pad offset difference
  grows to 34 and stays there through the end of the function.

Three fields marked read by the [core](../RE-002-i11390-rust-core-relocations-wave1/README.md)
and [alloc](../RE-002-i11390-rust-alloc-relocations-wave1/README.md) packets
can also be reconstructed using other sites. The replay starts from their
predecessors, without the three measured fields:

* Both +0x1236 and +0x144d call 0x2931940. Its 362-byte compiler body
  matches the earlier paired drop outside seven relocation fields. The
  compiler symbol at +344 identifies the same map drop as the caller's
  +0x1427 call to 0x292e980. This accounts for the four-byte displacement. The 171-byte
  inner function is checked using the pair's two shared symbols.
* The claim iterator at 0x238db80 is called at +0x988 and +0xba8.
  Its final two panic paths have the same LEA, indirect call and trap
  forms as the round iterator at 0x2385d50. Reusing both Location
  addresses from that placed peer gives 555/555 and confirms both displacements.
  The earlier sysroot representative supplies the body.

Both placements depend on linked evidence. The registered rows and
coverage totals are unchanged.

## Local claim experiment

The [alternate build](local.bin) wraps the same three claim fields in
a single tuple struct and clones the incoming claim into a local in
add_one before membership testing. The explicit clone is intentional.
Although the concrete type is Copy, the source form affects code generation.
These two changes are tested together. The original 5,250-byte build
is retained under prior_candidate.

The alternate function is 5,199 bytes (1,056 instructions), 17 shorter
than the 5,216-byte target. Both have 39 calls. In the [exception-table
comparison](local.json), all 12 corresponding landing pads are 17 bytes
earlier in the alternate build. The per-call pad groups and actions agree.

| Region | Node offsets | Alternate offsets | Observation |
| --- | --- | --- | --- |
| History preparation | 0x1255..0x1340 | 0x1244..0x132f | Eleven differing bytes, each 16 lower in Rust |
| From collector call through end | 0x1340..0x1460 | 0x132f..0x144f | All 228 bytes outside 15 relocation fields agree |
| Cleanup within that suffix | 0x140f..0x1460 | 0x13fe..0x144f | Same 81-byte extent, including the formerly longer register restore path |

The two regions are compared from their ends. No padding, truncation or
branch patch is applied. This locates the remaining length difference
before the first landing pad. It does not establish a full match or
resolve the independent call destinations. No byte credit is requested.

## Borrowed claim experiment

A second source variation keeps an owned claim for the result and passes
a reference to the same claim for the map entry. The private helper copies
the height locally before the membership check. Only the Rust source
changes. These are code generation hypotheses, not recovered declarations.

The two builds of [borrow.bin](borrow.bin) give a 5,166-byte section.
It is 50 bytes **shorter** than #115. Its value is that the
[comparison](borrow.json) accounts for the entire difference in terms
of specific instruction choices. The 5,199-byte experiment remains
closer in length. Neither earns byte credit.

| Check | Node #115 | Rust |
| --- | ---: | ---: |
| Complete instructions | 1,062 | 1,051 |
| Decoded NOPs | 35 (275 bytes) | 31 (252 bytes) |
| Two signer checks | 9 instructions (34 bytes) | 2 jumps (7 bytes) |
| Other instructions | 1,018 | 1,018 |

* At +0x143, Rust jumps to +0x185 to load the tag and compare it
  with 3. The node repeats those operations in place. Both reach
  +0x197 on equality and +0x18e otherwise.
* At +0x121e, Rust jumps to +0x180 to reload the map pointer and
  perform the same test. The node repeats both at +0x123e. The verifier
  checks the two branch polarities and all of these offsets directly.
* Rust increments r14 before shifting eax and storing rax. The node
  increments r14 after that store. Both then test r15, overwriting
  the arithmetic flags. The comparison pairs the increment across the
  other two instructions and rejects branches into the sequence. This
  is an instruction correspondence, without a claim about faults.
* Among the 1,018 pairs, 816 have identical bytes. All 159 other local
  branches have the same opcode and width and reach paired instructions.
  The other 43 have identical prefixes up to the compiler's final
  four-byte relocation field. All 39 call-site groups and 12 nonzero
  landing pads also correspond. The check does not claim identical
  callees, unwind bytes or runtime behavior.

The 27 extra signer-test bytes and 23 extra NOP bytes account for
the size difference. No code is inserted or deleted from either file.
The verifier checks these regions separately from the ordered pairs.

## Reproduce

Linux x86-64, Rust 1.95.0, Python 3.12, Capstone 5.0.7, pyelftools 0.33,
the pinned node and a writable work/ directory.

```sh
p=research/work-items/RE-001-i3914-round-insert-115
python3 -B "$p/verify.py" --rebuild-helpers
python3 -B "$p/verify.py" --rebuild-match
# Include all earlier experiments as well
python3 -B "$p/verify.py" --rebuild
python3 -B tools/run_tests.py tests --only tests/test_l1_shared_round_insert_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

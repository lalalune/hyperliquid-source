# RE-005 #3912 · Predict inner tuple writer calls and SpotDeploy byte-probe fields

Linux x86-64 #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base f9da05f51bbdb6ffc24375b003743eac78660f8a. Changes are confined to
probe.rs (MIT prefix model), verify.py (static comparisons), offline.log,
this explanation and MANIFEST.sha256. No registry or gate changes.

## Observations

The [inner writer](../RE-010-node115-action-inner-writer/README.md) already
matched 650/650 non-field bytes and recorded all destinations. Its
[byte probe](../RE-010-node115-action-inner-writer/only-bytes/README.md)
left a 118-byte Rust comparison with a single DWORD tag check. This replay
tests whether disjoint compiler bodies and the normal serializer predict
the fields without using the recorded destinations. The addresses were
known during analysis. This is a retrospective placement test.

* The Rust model uses the niche and variant order in
  src/action-wire/src/variants.rs. It retains the two observed comparison
  widths. At 0x36b1570 the 35-byte compiled prefix differs from the
  36-byte target prefix. The compiler schedules LEA before setting AL and
  branches back to a shared return. The target branches over a second RET.
  Both test the same operands and select the same exits. Only index 27
  reaches the tagged call among indices 0 through 91.
* The remainder is 107 bytes, 88 raw equal, 87/87 outside four PC32 fields
  and one PLT32. Only one of 215 indexed 143-byte bodies matches that
  suffix. The verifier checks the selected .eh_frame entries directly and
  decodes both prefixes. The +1 mapping is exclusively for the suffix.
  No instruction bytes are inserted or rewritten.
* The [ordinary serializer](../RE-005-node115-action-serialize-dispatch/README.md)
  has two complete compiler matches outside relocations. Predict the first
  aligned body after the probe. Follow its signed jump table at 0x799f5c
  to arm 27 at 0x36b1f95. The four string loads independently predict all
  four probe data fields, including the case distinction. Its SpotDeploy
  call reaches 0x3b58cc0. The next aligned FDE after that 6,483-byte
  serializer predicts the probe helper at 0x3b5a620. Its complete three
  bytes match the separately compiled Rust child. These adjacency rules
  are local hypotheses tested by held-out operands, not general linker rules.
* The [Wave 20](../RE-005-node115-wave20-rmp-serde-a-census/README.md)
  unlinked write_array_len body matches 685/685 non-field bytes in two
  of 44 equal-size FDEs. Choose the closer one to the writer. Using that
  twice and the two Action predictions explains 16 of 51 different bytes
  in the original 702-byte writer. All four PLT32 operands match S+A-P.
  The writer tests AL bit zero after the probe. Existing evidence excludes
  this path in normal named mode. Static linkage does not imply execution.

## Scope and limits

At this revision the mapped inventory's 4,875 distinct (start,size) pairs
intersect 4,358 of 6,240 action-wire pairs in byte-coverage.json. Another
320 mapped pairs have comparisons elsewhere and 197 lack any matching
pair. The 1,882 additional action-wire pairs need independent attribution.
The generated progress table reports 4,503 windows. These different sets
are not a denominator. The mapped bracket at 0x36b1570 now has compiled
support and an explicit writer edge. Its helper is outside that inventory.
The earlier whole-action-wire error formatting proof concerns other bodies.

Coordinator candidate 0x3b5a620..0x3b5a623 is raw exact with caller support.
This generic return sequence alone cannot establish exclusive ownership.
Do not register the 142/143 probe as a full match. Nine writer fields
(35 differing bytes), complete payload types, original codegen and link
layout, recursive helper and data identity and full unwind identity remain
open. No new full-module credit. The earlier negative comparisons stand.

## Evidence

Change types: non-ui

Test results: make doctor passed. make verify failed before packet creation
on the existing packet digest for src/node115-agent-erase-state/nonce.rs.
No shared files were changed. From the repository root run

```sh
p=research/work-items/RE-005-node115-close23-action-wire-proof
python3 "$p/verify.py" > work/close23-action-wire.log
cmp "$p/offline.log" work/close23-action-wire.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: The verifier runs rustc +1.95.0 for x86_64-unknown-linux-gnu
with -O, two codegen units, LTO off and object emission only. It checks
the recorded compiler input bodies, reads fresh ELF symbols and RELA
entries and compares predictions with target fields. Controls reject
36 individual byte corruptions and three alternate bindings. Recompiling
with upper limit 91 retains the entire tail but fails the prefix comparison.

Runtime logs: [offline.log](offline.log) preserves compiler hex, relocation
types, addends, predictions, observed fields and controls. Static only.

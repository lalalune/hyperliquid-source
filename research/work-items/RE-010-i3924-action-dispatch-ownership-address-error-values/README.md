# RE-010 #3924: address-parser error payload identity

Component: action-dispatch. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline: `120f09890`; inspected fetched main: `b2ebe0cd1d76501f989f9c9251794657670d54b6`.
Independently authored MIT Rust/checker; published dependencies retain their licenses.
Addresses are linked ELF virtual addresses, ends exclusive. No gate changes.

## Question and overlap

The prior [parser-error-edges](../RE-010-i3924-action-dispatch-ownership-parser-error-edges/README.md)
resolved cleanup targets but left concrete error types open. The
[CID address reader](../RE-001-node115-cid-address-reader/README.md) proved the
successful-value contract and used local error labels. The existing
`src/node115-shortstring-intern/address.rs` already models error categories.
The [CLI signer-reason packet](../RE-012-node115-cli-command-factory/signer-reason/README.md)
already connects the payload getter to its Display method and compares rendered
diagnostics. That overlap was found during the final fetched-main review.
This packet independently replays those bindings as support for a new compiled
Rust candidate retaining typed error values, and adds
full error-value comparisons (character and byte index, error precedence, and
retained error family). It does not claim a new grammar or new helper coverage.
The [primitive-types link packet](../RE-002-node115-primitive-types-link/README.md)
already identifies the rustc-hex formatter/iterator/core bodies used here.
Catalogue action-dispatch warns against interpreting agent splits as functions;
seed-candidates contains no inferred address seeds. Recent assignment branches
and fetched-main path changes were inspected; the unfinished packet is completed
on its existing branch without modifying other work.

## Binary observations

Preparation FDE `0x2c36330..0x2c36762` calls slot `0x64e0b88` twice,
at `0x2c3636d` and `0x2c363ce`. Its RELATIVE addend is parser
`0x150d640..0x150d941` (769 bytes). These are shared parser/helper boundaries,
not two additional dispatch handlers.

The parser loops through slot `0x64e0b90 -> 0x5c4dab0`, accepts iterator tag 2
for each of twenty bytes, and requires tag 3 on the last exhaustion check.
Tag 3 encountered early becomes error tag 1 at `0x150d83c`. Other iterator
errors retain the tag and payload through `0x150d8e7..0x150d91b`, then call
`0x14ccab0 -> 0x14cc440`. The constructor copies sixteen bytes from the input
into its `0x48`-byte object at offset `0x38`; its table pointer is `0x63fa408`.
The parser stores the object pointer at output+8 and result byte 1 at output+0.

The independently rechecked identity edge is table slot `0x63fa410 -> 0x14cb5c0`.
That complete 12-byte FDE returns `(object+0x38, 0x63f96f0)`. The returned
table has null drop, size 16, alignment 8; RELATIVE slots `0x63f9708` and
`0x63f9710` point to `0x5c4d9b0` and `0x5c4da30`. Fresh published
rustc-hex 2.1.0 Debug and Display bodies match those complete 124-byte FDEs
outside compiler relocation fields. Together with the constructor copy and
iterator payload, this grounds the `FromHexError` payload interpretation.
The raw table bytes, relocation addends, selected instructions, FDE/LSDA
records, file offsets and complete-body hashes are in `observations.json`.

The record also checks the three pre-decode message byte strings, parser
predicates and the UTF-8 decoder FDE. All selected extents decode completely;
internal direct branches land on instruction starts. This is bounded static
inspection, not a complete parser CFG or exceptional-path proof. Normal calls
are assumed to obey SysV register preservation. Formatter symbol names come
from compiled licensed Rust, not inferred original symbol names.

## Independent Rust comparison

`parser.rs` retains an anyhow error containing `FromHexError` for decoder
failures, a borrowed string for the invalid split, and owned strings for
short/nonzero-padding failures. The concrete first-party anyhow type identities
of the latter two paths remain an inference; their native allocation and
formatting bodies are not reproduced exactly. `compare.rs` independently
classifies errors and compares character/index values against a byte/character
oracle derived from the observed predicates and matched decoder.

51,332 fixtures cover every ASCII pair at offsets 0, 18 and 38, four padding/
prefix forms, UTF-8 widths and split boundaries, all six outcome categories,
whitespace, second-prefix exhaustion and error precedence. Counts are
`[1462, 373, 12, 37, 1217, 48231]` for address/short/boundary/padding/length/character.
Examples distinguish an invalid character's byte offset in the inner decoder
from its original-input offset. These are source-versus-source comparisons
supported by static target evidence; the captured ELF is never executed.

Two fresh Rust 1.95.0 builds use edition 2024, opt-level 3, ThinLTO,
overflow checks and at most two jobs. The outer parser is **747 vs 769 bytes**:
an extent mismatch, with no aligned-byte identity credit. The dependency
iterator is 953 bytes: 931 raw-equal, all 925 bytes outside seven four-byte
relocations equal. Each original relocation destination is recorded and the
iterator destinations are checked explicitly. Its core UTF-8 helper matches
140/140 raw bytes with no relocations. Formatter comparisons retain their
raw counts and every relocation in the JSON. No target bytes are patched into
source, and no layout-forcing linker is used. No helper coverage is new.

Controls reject changed selected instructions, adjacent false parser starts,
changed error-table targets, two non-relocation iterator bytes, one core-helper
byte, and three compiling source mutations: uppercase prefix, changed padding,
and erased hex-error type. The last preserves an error message while losing
its typed payload. No successful narrow comparison is full parser identity.

## Reproduce

From repository root, no arguments:

```sh
python3 research/work-items/RE-010-i3924-action-dispatch-ownership-address-error-values/replay.py
make -j2 doctor verify
make -j2 reproduce
git diff --check
```

Requires the authenticated target, Python with Capstone/pyelftools, rustc/Cargo
1.95.0, the existing vendored anyhow 1.0.86, and locked rustc-hex 2.1.0 in the
local Cargo cache. Cargo runs offline/locked. `Cargo.lock` binds the published
archive checksum. Tool versions are recorded in JSON. Paths derive from the
script location; temporary builds stay under ignored `work/`. Only independently
compiled test programs execute. `--record` explicitly regenerates observations;
ordinary replay compares them. Symbol hash suffixes alone are normalized during
record comparison, never target instructions or symbol identities.

## Results and remaining gaps

`offline.log` retains exact commands/results. The first resumed replay passed
comparisons but rejected the unfinished saved record, which lacked the newly
added FDE file-offset/LSDA fields. Regeneration after inspecting those fields
retains the corrected evidence; no assertion was removed to make it pass.
The initial outer-parser extent mismatch remains preserved.

Open: outer-parser code identity, exact original anyhow versions/type metadata,
allocator and panic/location-data closure, all exceptional paths, full caller
coverage and whole-component identity. The table edge supports concrete
hex-error ownership, not identity of every error object. It is corroboration
of the earlier CLI finding; the new result is the typed-value comparison and
its preserved complete-parser extent mismatch, not a newly discovered table. Full suite/catalogue
validation remains with the coordinator. Next: reproduce the parser's three
error constructor bodies and type/format metadata without assuming the original
anyhow version from a local successful build.

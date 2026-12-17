# RE-007 #3920 · Priority row paths through two DEX layouts

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base fd0196d444, independent MIT Rust. Static ELF VAs. No captured
code executed. Both candidates remain unmatched, with zero byte credit.

## Evidence

Change types: non-ui

Proof of change: Two [unattributed closure rows](../RE-007-node115-dex-registry-owned-inventory/inventory.tsv)
now have a Rust comparison covering every ordinary path through the row
step. [Exchange priority](../RE-010-node115-exchange-priority/README.md)
identified the role and exercised batches. This comparison checks the
per-row state offsets, both calls from each collector, and how the
compiled row steps reach different [book selectors](../RE-007-node115-dex-registry-logic-byte-matches/README.md).

| FDE (end exclusive) | Collector calls | Houses length | Selector | DEX length |
|---|---|---|---|---|
| 0x543f7c0..0x543f987 | 0x5ba33a2, 0x5ba3456 | +0x7d0 | 0x5b03ae0 | +0x3ad0 |
| 0x54413e0..0x54415a7 | 0x5b8b282, 0x5b8b336 | +0x1340 | 0x5b03a10 | +0x4640 |

Observed from each FDE start. A row is 72 bytes. Size tag other than one
yields error 0x62 before the registry check. At +0x4f, asset / 10000
must be below the house count. The check retains a 0x156 drop and a
panic edge at clearinghouses.rs line 11 column 29. No house contents
are subsequently read. Selector at +0x75, best pair at +0x84. Either
zero price or a zero midpoint goes to error 0x196 carrying an external
ID. Otherwise lots times max(row price, floor midpoint) must fit below
2^63 - 1 or error 0x6d replaces the previous error. End-of-input,
error and success have distinct return tags 2, 0 and 1.

Test results: Run `python3 verify.py` and
`cargo +1.95.0 test --offline --locked` in this directory. The two
fresh release builds use 16 codegen units, opt-level 3, overflow
checks. Each of the 13 syntactic branches-to-exit paths per target
agrees after the transformations below. The checker rejects mutations
of all 13 destinations including a switch to the other valid selector,
the size guard and the cost limit. Two Rust tests cover both layouts.

Runtime logs: [offline.log](offline.log) records hashes of both raw
extents, versions, commands, relocation triples (object field, target
field, target VA), path digests and controls.

## Scope of the comparison

Both Rust bodies are 449 bytes against 455. The Rust error path sets
BP to 0x196 before the external-ID split at +0xbd. Node #115 sets it
in both arms (+0xc2 and +0x10e). The Rust shared error block precedes
the product block. The target places it after that block. The cold
external-ID addition moves too. This is diagnostic control-flow
evidence only. No aligned window is submitted.

The checker enumerates both outcomes of each conditional through ret
or ud2, following jumps and expressing jbe as reversed ja. It defers
the 0x196 tag until the old-error check across only register operations
independent of BP. Other instructions compare as byte strings, except
for the exact pinned RELA targets. Cleanup suffixes compare separately
in linear order. Exception edges, callee semantics, original source
types, and ownership remain open. The price helper reads synthetic
fixture values. The location is intentionally aligned. No progress
gate or component denominator changes. Next test how the compiler
duplicates the 0x196 move across the wire-ID branch.

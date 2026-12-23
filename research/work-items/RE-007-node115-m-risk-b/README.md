# RE-007 #3916 · Risk diagnostic vtables on Linux x86-64 #115

Can a linked Rust visitor family reproduce complete risk diagnostic tables,
including the method behind each dynamic relocation and the string it reads?

Target artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Main fb70a31a1abb64d7b659372828a5ff54f225d06f. The local
RE-007-node115-leverage-aggregate-source packet links
[lalalune #3916](https://github.com/lalalune/hyperliquid-source/issues/3916)
and RE-007-i3916-risk-relocations identifies the risk assignment. Valid
outstanding scope on this revision. Live issue metadata and authorship
were unavailable offline.

## Observations

116 complete .data.rel.ro objects (3,712 bytes), 22 names, 66 distinct
25-byte method FDEs. Both RawMargin types have eight instances each,
the other twenty types have five each. No interval overlap against 17,078
data_windows rows in research/data-windows.json and research/data-windows/*.json
on the inspected checkout. RE-007-i3916-risk-expectation-bindings checked
seven UserState formatter bindings. This excludes UserState and adds linked
data comparisons in the style of RE-006-i3915-orderbook-expected-vtables.
candidates.json is for coordinator review only. No code credit or gate change.

The compiler supplies each 32-byte table in tables.bin. All four file words
match (0,0,1,0). Both ELFs have only R_X86_64_RELATIVE at +24 within each
table. Raw equality alone loses the method identity. Replay pairs by the
full diagnostic text, checks the method FDE against the compiler symbol,
and recomputes only the RIP displacement [14,18) from the resolved target
literal VA and instruction end. All 25 placed bytes and all length-delimited
.rodata bytes match. No table masking. This validates resolved references
without predicting placement or distinguishing identical formatter copies.

records.json stores use [containing FDE start, LEA VA, instruction hex],
target [slot destination, raw code hex, literal VA], source [table VA,
slot destination, raw code hex, literal VA], name (literal text), adjacent
negative VA and target relocation. For example 0x1e524a1 selects 0x6424630,
whose +24 selects 0x2420040 reading struct LiquidationCounters at 0x7ba728.
0x6424610 has the same file bytes and fails the referent check.
All 116 reject an adjacent different diagnostic, method+1, wrong relocation
kind, zero alignment and a one-byte literal shift with adjusted displacement.

## Inference and limits

The one-method dyn Expected interpretation follows the rebuilt Rust type,
header, slot, method and diagnostic. LEAs are decoded at candidate sites
inside indexed FDEs, without proving CFG reachability. This tests selected
diagnostics only. Original source types, linker provenance, surrounding
objects, module completeness and runtime risk behavior remain open.

## Root replay

    python3 research/work-items/RE-007-node115-m-risk-b/replay.py
    (cd research/work-items/RE-007-node115-m-risk-b && sha256sum -c MANIFEST.sha256)

Uses work/index/node-115-fde.tsv and the cached locked serde_core 1.0.229
(the project orderbook packet's lock resolution with the root renamed,
since fresh offline resolution rejects the yanked version). New MIT Rust
uses unit visitors and a retained trait-object slice. Neither ELF runs.

    cargo +1.95.0 build -j2 --locked --offline --release --manifest-path research/work-items/RE-007-node115-m-risk-b/Cargo.toml --target-dir work/mrisk

rustc 1.95.0 59807616e, cargo 1.95.0 f2d3ce0bd, Python 3.12.3,
Capstone 5.0.7, pyelftools 0.32, GNU binutils 2.42. Default release
produced 21-byte methods. ThinLTO produced 25 and a fresh build reproduced
all three output files. make doctor passed. make verify initially reported
tools/elf_index.py at bf0aa9064, then passed after main advanced to fb70a31a1
before packet staging. No shared fixes made.

## Owner update (2026-12-23, risk lead)

The 25 Expected vtables of `OutcomeSideSpec`, `OutcomeSpec`, `OutcomeTracker`, `SettledOutcomeHistory` and
`SettledOutcomeSpec` (five each) are registered under `exchange`: the reviewed RE-001 `type-owners.tsv` gives those
types to exchange, and their serializers and visitors moved there earlier. `replay.py` takes the component from
`EXCHANGE_TYPES`; ids, bytes and relocations are unchanged. The replay output is in
[RE-007-i3916-risk-table-owners/offline.log](../RE-007-i3916-risk-table-owners/offline.log).

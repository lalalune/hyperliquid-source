# RE-007 #3916: maintenance-margin tree search data closure

Component `risk`; sole target Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `fdcbf3969`; main inspected at `8bfb832d3`. New MIT replay code only.
No captured code is executed or emulated; compiler tests execute reconstructed
Rust. Existing commits, source crates, registries and gates are unchanged.

## Bounded result and overlap

The preceding `RE-007-i3916-risk-rebuild-range-abi` packet left 18 internal
relocations of the 1,429-byte B-tree boundary search unresolved. The older
`RE-007-node115-margin-tree-range` packet established its logical traversal
and decoded four jump tables, without reconstructing their compiler RELA
records. This increment reconstructs the complete 64-byte jump-table dependency
and validates all code-to-data bindings. It adds no function coverage.
The current seed catalogue is empty; actual FDEs and retained work items supply
boundaries. Latest main includes the earlier margin-operands packet; its
`src/clearinghouse/src/margin_tiers.rs` agrees with this checkout.

| Comparison | Result |
| --- | ---: |
| Original compiler object versus complete target FDE | 1,357/1,429 raw-equal |
| After independently supported address placements | 1,413/1,429 raw-equal |
| After four additional **observed** data bindings | 1,429/1,429 raw-equal |
| Compiler-relocated four jump tables | 64/64 raw-equal |

The last body row is a binding-consistency result, **not independent identity**.
Four four-byte displacements still require selecting among identical data
copies by reading the scored body. There are no byte masks in the final
comparison; the conservative result retains these 16 bytes as unresolved.

## Original observations and compiler evidence

Coordinates are original ELF VAs; replay maps sections to file offsets.
The complete helper FDE is `0x35c14a0..0x35c1a35`. The complete wrapper FDE
`0x3cd80d0..0x3cd8292` calls it at `0x3cd8166`. Both are decoded to instruction
boundaries. Every direct branch and every reconstructed table destination must
land on a decoded helper instruction. The maintenance/backstop arithmetic
callers of this wrapper are established in the preceding packet.

The Rust 1.95.0 compiler emits one 64-byte table section with sixteen PC32
relocations to its own text section. Replay applies `S + A - P`, scans only
`.rodata` for the resulting complete table and requires a unique placement:
`0x797cac..0x797cec`. The four runtime table bases are 16 bytes apart. Their
entry targets, relative to the helper start, are:

```
160  287  448  414
468  585  684  714
860 1007 1167 1125
1195 1284 1372 1397
```

This determines twelve code PC32 fields without reading their target operands.
The other two independently bound fields are GOTPCREL panic calls. A disjoint
risk helper, FDE `0x3ebd810..0x3ebda3a`, calls slot `0x64df6b8` at `0x3ebda34`;
its ELF RELATIVE entry points to FDE `0x1680e80..0x1680eac`. The established
panic_fmt attribution is from `RE-007-node115-risk-rank-collect`; replay checks
the decoded witness and compiler panic symbol. The panic body remains open.

Both panic messages and both 24-byte Locations have **three matching copies**.
Content alone cannot pick their addresses. Observed message addresses are
`0x79800d` and `0x798043`; observed Locations are `0x6465248` and `0x6465260`.
Their ELF RELATIVE path pointers resolve to the exact compiler path for
`library/alloc/src/collections/btree/search.rs`, at 112:21 and 121:21.
Replay preserves all candidates, checks content and path relocations, then
records the observed binding separately. Every alternate copy is a negative
control. No proximity rule or disjoint Location witness is claimed.

`comparison.json` retains the complete source symbol/FDE size, 18 source RELA
records, compact original instruction bytes at each field, original table
bytes, sixteen table RELA entries, direct CFG edges, all candidate addresses,
input hashes and tool versions. `placed.hex` is compiler output relocated with
those documented bindings; inverse relocation recovers the original object.
No target bytes are inserted into the compiler output.

## Reproduce

From the repository root, offline Linux x86-64:

```sh
python3 research/work-items/RE-007-i3916-risk-rebuild-tree-data/replay.py
```

No arguments are needed; replay only writes temporary objects under ignored
`work/`, never tracked files. It builds the prior independently authored range
probe twice, using rustc 1.95.0, edition 2021, opt-level=3, overflow-checks=on,
codegen-units=16, and `llvm-args=-simplifycfg-sink-common=false`. This is a
reconstruction configuration, not recovered original build provenance.
Licensed Rust `alloc` implements the B-tree helper; these are dependency bytes,
not newly authored first-party logic. No Cargo fetch or target execution occurs.

Two identical clean builds and 51 rejected corruption controls pass. Controls
cover all sixteen entries, all eighteen code bindings, all eight duplicate-data
alternatives, opcode/truncation errors, table extent/type/section/offset/edge
errors and shifted placement. Seven existing Rust tests also pass, including
1,350 bound/storage combinations, unsigned endpoints, invalid ranges, internal
separators and borrowed-row identity. Exact commands and results are retained
in `validation.txt`. `make doctor verify` and `make reproduce` pass; full suite
and catalogue remain coordinator-owned.

## Remaining gaps

This closes the compiler-produced jump-table data dependency and explains all
18 code operands. Four placements remain observation-dependent. Original
linker pooling, the panic implementation, exception/unwind identity, ownership
construction and whole-program integration remain open. The caller wrapper
still has unequal extents (437/450); this packet does not change it. No gate or
whole-component identity claim is made. Next recover independent provenance
for the four duplicate-data selections or the complete panic_fmt body.

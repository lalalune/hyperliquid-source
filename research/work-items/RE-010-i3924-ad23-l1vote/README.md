# RE-010 #3924 · Owned ValidatorL1Vote handlers

One Rust function reproduces the three private callees of arm 21 in
`action-dispatch`. The three bodies match outside their ELF relocation
operands. Resolving those operands to the observed providers and table
bases reproduces all 4,929 bytes. Both jump tables and the unwind records
also match for every copy.

The only reference is Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The source base was `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
The function inventory at `2c1232ba36cc92baa7d493dcf11d302d2f96fb4e`
lists these three as private callees in group C. The caller, outer drop,
nested helpers and data tables are outside the [three-window shard](../../byte-windows/action-dispatch-ad23-l1vote.json).

## Reproduce

Use Python 3.12, Capstone 5.0.7 and rustup with rustc 1.95.0,
LLVM 22.1.2 and the x86_64-unknown-linux-gnu standard library installed.
Run from the repository root.

```sh
p=research/work-items/RE-010-i3924-ad23-l1vote
python3 -B "$p/verify.py"
rustup run 1.95.0 rustfmt --edition 2021 --check "$p/l1vote.rs"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[The verifier](verify.py) hashes the image before parsing, builds temporary
objects and checks all retained records against the results. Its optional
`--write` flag regenerates the records, disassembly, case matrix, object
bytes and shard. `--shard` accepts an identical staged shard on a shared
machine. The production-shaped object stays unlinked. The tests execute
the independent Rust implementation with synthetic providers.

## Evidence

Change types: non-ui

Test results: Two clean compilations of each layout agree on code,
relocations, tables and unwind data. The ordinary build serves both the
central and timed copies. The recording build adds `--cfg recording`.
Each copy reaches all 362 handler instructions and all 21 instructions
of the outer drop under static interpretation. Both native Rust test
builds pass 224 cases and three unwind tests each.

Proof of change: [Rust source](l1vote.rs), [unplaced compiler bytes](rebuilt.hex),
[complete target disassembly](instructions.tsv) and [comparison records](records.json)
capture the implementation and its extent, raw differences, relocations,
table entries, local branches, frame pairs and negative builds. The
addresses below are unrebased ELF virtual addresses. Ends are exclusive.

Runtime logs: [The offline Linux log](offline.log) records a fresh build
and verification on a shared Boat machine, including compiler options,
versions, controls and the staged shard digest. The captured node was
read only as data.

| Copy | Complete handler | FDE | Entry call | Raw equal | Equal outside relocations | Placed equal |
| --- | --- | --- | --- | ---: | ---: | ---: |
| Central | 0x2bef7b0..0x2befe1b | 0x1188800 | 0x285c689 | 1,523/1,643 | 1,519/1,519 | 1,643/1,643 |
| Timed | 0x54cbc70..0x54cc2db | 0x13540d8 | 0x50a5309 | 1,525/1,643 | 1,519/1,519 | 1,643/1,643 |
| Recording | 0x54cc2e0..0x54cc94b | 0x135412c | 0x50a5739 | 1,525/1,643 | 1,519/1,519 | 1,643/1,643 |
| Total | | | | 4,573/4,929 | 4,557/4,557 | 4,929/4,929 |

Each caller is a 1,071-byte FDE. The verifier decodes it and checks the
unique direct call to the corresponding handler. The handler must span
both the full node FDE and the full Rust function symbol. Every local
branch lands on an instruction boundary. The comparison excludes only
31 four-byte compiler operands per copy, of types PC32, PLT32 or GOTPCREL.
The placement test independently checks the instruction operand class
and destination, then writes `S + A - P` to a temporary copy of the
unlinked code. It accounts for the second seven-cell table at a 28-byte
offset from the first. All 42 table cells are resolved from their own
object relocations and checked against the image and branch boundaries.
No code or data from the node is embedded in the Rust implementation.

| Copy | First and second tables | Outcome clone | Apply | Outer drop |
| --- | --- | --- | --- | --- |
| Central | 0x60a520, 0x60a53c | 0x2ce2ce0 | 0x2913750 | 0x2ca1930 |
| Timed | 0x926a9c, 0x926ab8 | 0x566e8e0 | 0x50d3f40 | 0x563cb50 |
| Recording | 0x926ad4, 0x926af0 | 0x566e8e0 | 0x50d3530 | 0x563cb50 |

The verifier resolves the lookup, tracker, allocation, release and panic
slots through the ELF relative relocations. It checks the imported
`memcpy` and `_Unwind_Resume` symbols through the dynamic and PLT records.
The 82-byte drop and its six cells are additional context already covered
by action-wire. Frame comparison checks the range, 68 call frame bytes,
32 CIE bytes after blanking the personality address, the personality
name, 73 LSDA bytes, types, all eleven call-site rows and filters.
Absolute placement of the frame records is outside this comparison.

## Observations and interpretation

The vote enters by value. For a leading word below `0x800000000000000d`
the handler calls the lookup behind `0x64e4f18` and uses the returned
20-byte voter when present. Otherwise it retains the input user.
It passes a clone to the tracker behind `0x64e79a0`. With success word
`0x1a2` and byte 1 it passes a fresh clone to apply. Each error copies the
full 112-byte response. Success writes the word and a boolean. The
recording copy shifts mode, stake and tracker by `0xb70` from offsets
`0xb9a`, `0xd88`, `0x4058`. The 12 time bytes remain at `0x60`.

The MIT layout and clone model adapt
`research/work-items/RE-010-node115-validator-l1-vote-match/l1vote.rs`
at `40f329ca2ad8ed0e4ccdc754648acb81fec17af8`, SHA-256
`18fe55ca4822520fdf56186c3d7edf01144c05544d5729b97597b57632d40359`.
The earlier entry treats this callee as external. Here the Rust caller
clones the borrowed action into an owned input. The model interprets
the lookup as `Option<User>` and the tracker response as
`Result<bool, Error>`. At `0x3691f51..0x3691f70` the tracker tests the
result of `0x3f0e460`, selects zero or one, stores it at offset 2 and
writes `0x1a2`. This supports the boolean interpretation on that edge.

[Static replay](replay.py) reuses the digest-checked
[handler fixture](../RE-010-node115-validator-l1-vote-handler/verify.py).
The first 57 observations reproduce its earlier table. The expanded
[236 rows](cases.tsv) cover both voter alternatives, all seven clone
arms, empty strings and all thirteen internal outcome niches. Each
copy runs another nine controls. Synthetic faults at lookup, either
nested clone, tracking, apply and either failed allocation select cleanup
through the actual LSDA. The interpreter checks the outer drop and
resume token. A second fault during cleanup reaches the panic slot.
A deliberately returning allocation-error hook reaches the trap.
These injections test control flow and make no assertion about which
providers can unwind in a live node.

[Native tests](cases.rs) compare the representable cases by returned
status, voter, clone contents, independent live buffers, capacities and
drop counts. They use typed examples for opaque payloads where the
interpreter checks copying arbitrary fill bytes. Two injected outer
niche words and ten noncanonical tracker bytes remain interpreter-only.
Three caught Rust panics check single input destruction during lookup,
tracking and apply.

## Counterexamples and remaining scope

* Default LLVM instruction sinking yields 1,613 bytes and a different
  frame range, call frame program and LSDA. The matching profile disables
  instruction sinking in InstCombine.
* Modeling the tracker status as a byte and comparing it to 1 still
  yields 1,643 bytes. Five second-table destinations, 301 bytes outside
  relocation fields and the LSDA differ. Inverting the Rust acceptance
  branch fails the first empty-string case.
* Per copy, the checks change each code byte, each of the 31 bindings,
  all 56 table bytes and 173 compared frame bytes individually. The
  relocation-only comparison tolerates 124 displacement-byte mutations.
  The placement comparison rejects them all. Eight separate semantic
  mutations each change at least one interpreter observation.

The probe establishes this caller-visible behavior and object layout.
Names, module boundaries, types and compiler options are hypotheses.
The providers for lookup, tracking, application, nested outcome handling
and allocation remain contracts. This packet makes no claim of their
behavioral equivalence, a complete dispatch implementation, a linked
node build, whole-ELF identity or live execution.

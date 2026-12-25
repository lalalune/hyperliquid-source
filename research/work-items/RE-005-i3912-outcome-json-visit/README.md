# RE-005 #3912 · OutcomeDeployOperation and the BB vote payload

Action-wire on Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `7f21f18d2f99514a8d8d5c84635931ecb883bada`. This packet tests the
parent of the [JSON outcome readers](../RE-005-i3912-json-outcome-readers/)
and the cleanup selected by slot 75 of the global vote drop table.
All ranges are whole ELF .text FDEs with exclusive ends. All observations
are static. No captured program or probe was executed.

## Results

| Start | End | Interpretation from Rust | FDE | Raw | Equal outside object relocations |
|---|---|---|---|---:|---:|
| 0x44bd910 | 0x44be096 | OutcomeDeployOperation, JSON StrRead | 0x12a6924 | 1686/1926 | 1682/1682 |
| 0x230e5f0 | 0x230e6ab | SetUsdcEvmContract drop | 0xcfe538 | 180/187 | 179/179 |
| 0x59553f0 | 0x59554ab | Second copy of the same drop | 0xfba1b0 | 180/187 | 179/179 |

Only the **unplaced** visitor at offset zero of [visit.bin](visit.bin)
is proposed for action-wire. Its [record](visit.json) carries 28 PC32,
23 PLT32 and 10 GOTPCREL fields from rustc. No placement credit,
duplicate dependency credit, helper credit or component gate change.
[visit-placed.bin](visit-placed.bin) and [placed.bin](placed.bin) are
separate static placement experiments. The [log](offline.log) retains
raw and fixed counts, disassembly references, callee mismatches, hashes,
CFI comparisons and placement results.

## JSON vote dispatch

The signed table at 0x7d9b20 in 0x4730610 selects block 0x4730931
for slot 84. The E8 at 0x4730936 calls 0x44bd910. The caller copies
176 bytes on success and writes tag 0x68. In the independent
[vote model](../../../src/node115-alt-trading-action-deserialize/src/vote_global.rs)
this is VoteGlobalAction::LL. A second route in 0x4730180 selects
0x4730384 via slot 5 of 0x7d9938, then calls the same reader at
0x4730389. This corresponds to ValidatorL1VoteAction::O.

The [probe](outcome.rs) retains serde_json::from_str for the existing
[OutcomeDeployOperation](../../../src/node115-alt-trading-action-deserialize/src/outcome.rs)
model, with the same IO cleanup users as the [vote harness](../RE-005-i3912-json-vote-register/).
The stock 16-CGU build and the vote harness each yield 2,005 bytes with
62 relocations. Raising only LLVM's capture-analysis use limit to 512
in the final probe yields 1,926 bytes with 61 relocations. A three-CGU
control at the same limit also yields 1,926 bytes and 61 fields but
fails at fixed offsets 127, 128, 140, 141, 164 and 165. The original
compiler settings remain unknown.

Both variant selectors, 0x3fb9700 and 0x3f7b5d0, call 0x445bea0.
Its 707-byte Rust field visitor resolves the 13 strings at 0x648b0c8.
The quote dispatch at 0x7cfa20 has eight newtype errors, five struct
errors and the selector error. Its 14-cell neighbour at 0x7cfa58
contains 13 payload destinations plus the error path. The PC32 field
at +269 refers to the first table symbol with addend +52. The other
60 fields have addend -4. All are four-byte zero operands, verified on
instruction boundaries in both objects and the target.

| Index | JSON name | Call | Payload reader |
|---:|---|---|---|
| 0 | registerTokensAndStandaloneOutcome | 0x44bda48 | 0x4029e30 |
| 1 | registerTokensAndQuestion | 0x44bdd3c | 0x406ee60 |
| 2 | settleOutcome | 0x44bdc1a | 0x411bc80 |
| 3 | settleQuestion2 | 0x44bdc6d | 0x41105e0 |
| 4 | changeOutcomeDescription | 0x44bdb3d | 0x3fb45e0 |
| 5 | registerAndAssociateNamedOutcome | 0x44bddea | 0x3fb1d70 |
| 6 | changeQuestionDescription | 0x44bde22 | 0x3fa8010 |
| 7 | registerTemplate | 0x44bdce9 | 0x40b3d90 |
| 8 | registerTemplateGroup | 0x44bde78 | 0x4064c00 |
| 9 | registerStandaloneOutcomeFromTemplate | 0x44bdb9e | 0x40f74a0 |
| 10 | registerQuestionFromTemplate | 0x44bde4a | 0x3f937b0 |
| 11 | registerAndAssociateNamedOutcomeFromTemplate | 0x44bdb12 | 0x3faff10 |
| 12 | setSubDeployers | 0x44bdb59 | 0x3fc70d0 |

[visit.py](visit.py) verifies each arm's first call. Each compiled payload
reader has a unique full-body match in the target FDE search. Their
CIE, CFI and LSDA comparisons pass, as do those of the selectors, string
visitor, Expected formatter and invalid_type helper. The root LSDA is
at 0x33bd28. Its two panic records name serde_json read.rs at 570:9
and de.rs at 1882:17. The checker follows the Expected vtable at
0x647b348 through +24 to 0x5c4f180.

### Placement and limits

The separate experiment finds the paired table by searching .rodata
for all 28 relative offsets. It selects each payload by the unique
match above. It selects one of two copies of each selector by proximity
to its sibling called by 0x4730610. For repeated field slices and names
it chooses the nearest complete match to the variant array and to the
sibling name at 0x7d2adf respectively. It takes common call, GOT,
formatter and panic references from other readers including 0x44be270.
All 61 predictions reproduce the complete visitor via S+A−P. Moving
any individual field fails equality. The selection rules depend on
observed #115 layout. They do not establish a general linker model.

Four local helpers differ. The probe produces 207 bytes for each error
constructor versus 102 at 0x3ef1a90 and 71 at 0x3ef3450. It produces
258 bytes for the JSON error drop versus 103 at 0x44e1540. The checker
replays the corresponding [error constructors](../RE-002-node115-json-reader-error-copies-link/)
and [error cleanup](../RE-002-node115-json-error-cleanups-link/) against
their independently linked archives. The local OutcomeDeployOperation
drop has 1,189 bytes. A different compilation unit has the same symbol
and a 789-byte body. Its nearest match among nine qualifying FDEs
is 0x44e35c0, used for the three cleanup calls. The STB_LOCAL
distinction and both compiler bodies remain in the evidence.
Transitive calls, the allocator, the unwind runtime and a single
equivalent build remain open.

## VoteGlobalAction::BB destruction

Slot 75 of 0x7d9b20 calls 0x46ad600 at 0x4730d86. Its nested slot 2
calls 0x3c7bff0 at 0x46ad781. The outer reader stores tag 0x5f and
32 payload bytes at +8. In the Rust model this path is
SetUsdcEvmContract::Rows, the only arm owning an allocation. The
[map model](../../../src/node115-alt-trading-action-deserialize/src/types.rs)
offers a VecDeque of (Address, u64) or a BTreeMap. The [drop probe](drop.rs)
checks both row size and payload size at compile time.

[check.py](check.py) matches both 779-byte VoteGlobalAction parents
and all 110 signed table cells. Subtracting 20 from 0x5f yields the
unique slot 75 for the +377 block. It advances the payload pointer by
eight and tail-jumps to the matched destructor.

| Parent | Table | Tail jump | Drop | BTree cursor |
|---|---|---|---|---|
| 0x230d620 | 0x5ea480 | 0x230d7a4 | 0x230e5f0 | 0x2445350 |
| 0x5954700 | 0x9377b8 | 0x5954884 | 0x59553f0 | 0x51dcbd0 |

The drop returns for a first word greater than 2^63, branches on
negation overflow for the tree tag 2^63, skips zero and otherwise
sends the capacity times 32 to sdallocx through 0x64df4a0.
The tree branch drains a cursor until the result is empty.

The vote harness emits a 58-byte drop. One CGU for the typed probe
yields the qualifying 187-byte body and a 922-byte cursor. A two-CGU
probe retaining next_back and the map drop yields a different 187-byte
body and a matching 938-byte cursor. All 22 disjoint matches for that
second drop were partitioned by proximity to the first two matches.
Each group, of size 12 and 10, agrees on its cursor and the shared
allocator slot. The checker places the one-CGU fields at +48 and +167
from these groups. It also checks the two cursor panic records and
[Wave 20 placements](../RE-002-node115-wave20-mono-link/). Both drops
and both cursors reproduce all bytes after placement. Equivalent type
layouts remain possible. The caller, dispatch and Rust symbol jointly
support the proposed identity.

## Offline reproduction

Use Linux x86-64, rustc and Cargo 1.95.0, the cached locks, Python
3.12.3, Capstone 5.0.7 and pyelftools 0.33. Run at the repository root.
Two independent final compilations shared a locked dependency directory.

```sh
set -eu
q=research/work-items/RE-005-i3912-outcome-json-visit
out=$(mktemp -d work/outcome.XXXXXX)
bash "$q/build.sh" "$out/base" deps
for name in a b; do
    bash "$q/build.sh" "$out/$name" "$out/base"
    python3 -B "$q/check.py" --build "$out/$name" >"$out/$name.log"
    python3 -B "$q/visit.py" --build "$out/$name" >>"$out/$name.log"
    cmp "$q/offline.log" "$out/$name.log"
done
cmp "$out/a/candidate.json" "$out/b/candidate.json"
python3 -B tests/test_action_wire_outcome_json_visit_115.py -v
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

Omit both build arguments for archive-only replay. The test replays
both comparisons, rejects a shifted second table, swapped labels,
changed LSDA, the wrong local cleanup, a swapped cursor and a wrong
vote slot. All generated outputs stay below work/ unless the explicit
archive-writing mode is selected.

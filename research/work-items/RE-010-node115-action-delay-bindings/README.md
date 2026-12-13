# RE-010 · Action delay, exemption and ALO checks

The component is `action-wire`. The sole target is Linux x86-64 node #115
`artifacts/node/115/hl-node` with SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`.
The bounded question is whether three previously matched dispatcher bodies
have the same jump-table destinations and whether their order predicates
can be rebuilt. All addresses are original virtual addresses unless marked
as linked. The two new implementations are in `src/action-wire/src/delay.rs`
and the [native layout fixture](batch.rs).

## Observations

The [prior independent comparison](../RE-010-node115-action-logic-byte-matches/std_logic/main.rs)
used fixed-false functions for the 56-byte Order and 80-byte BatchModify
predicates. A caller comparison alone leaves both behaviors untested.
The new comparison reuses only the prior enum, field layouts and three
dispatch methods in an isolated build, replacing both targets. It obtains
the targets of every signed table displacement relative to the enclosing
function. [records.json](records.json) contains the raw target and linked
bodies, both copies of each table, displacement offsets, and all raw differences.

| #115 FDE | Table | Entries with equal destination offsets | Interpretation |
| --- | --- | --- | --- |
| 0x36c2fa0..0x36c2ff1 | 0x79ab60 | 92/92 | Three priorities or recurse on inner action |
| 0x36c3000..0x36c3028 | 0x79acd0 | 92/92 | False on exactly the 20 paired user actions |
| 0x36c5680..0x36c5711 | 0x79b400 | 92/92 | Order, BatchModify, Modify, MultiSig or false |

The biased tag calculation maps values below 0x86 to index 20.
MultiSig at index 52 follows the pointer at +0x20 for priority and ALO.
Exemption is computed on the outer tag. Modify at index 12 checks bytes
+0x29 and +0x20 directly. [dispatch.tsv](dispatch.tsv) records all cases.

- At `0x36c56f6` the direct call reaches `0x38ffea0..0x38ffef1`. Two
  iterator words bound rows of 56 bytes. The pointer advances through
  the first failed row. A nonempty sequence passes if every byte +9 is
  2 and every byte +0 is zero. The first read checks sentinel 3.
- At `0x36c56d5` a tail jump through `0x64e8f80` reaches
  `0x41d5d10..0x41d5d8c`. The length limit is 10,000. Rows of 80 bytes
  contain the same tested offsets shifted by 24 bytes. Oversize builds
  error 0x158 and calls `0x42320d0`. Its range test at `0x4232117`
  routes 0x158 to the return at `0x423228a` without a release of owned
  data. The fixture models the 112-byte error storage and an owned
  alternative to preserve the drop obligation. Only 0x158 is constructed.
  No meaning is assigned to unobserved fields or the other alternatives.

[orders.tsv](orders.tsv) contains 30 synthetic cases from the Python
instruction model, including empty, 10,000 and 10,001 rows, early rejection,
the iterator advance and the observed drop branch. The other byte fields
contain 0xff. The Rust tests also exercise nested wrappers, every table
entry and wrong payload types.

## Reproduce

Use Linux x86-64, Python 3.14, GNU nm and Rust 1.95.0 at the repository
root. The verifier builds twice under ignored work directories. It uses
edition 2021, opt-level 3 and overflow checks, with ThinLTO for the linked
driver. It also extracts the active release object from the locked offline
Cargo graph. The linked driver and captured binary are never launched.

```sh
export PYTHONDONTWRITEBYTECODE=1 CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=3
python3 -B research/work-items/RE-010-node115-action-delay-bindings/verify.py
CARGO_TARGET_DIR="$PWD/work/action-wire-115/target" cargo test --offline --locked --manifest-path src/action-wire/Cargo.toml --test delay
```

## Evidence

Change types: non-ui

Test results: [Offline comparison](validation.txt) and [Rust tests](../RE-005-node115-action-signing/validation.txt)
cover the working tree above. Both clean builds must reproduce identical
records, compiled bytes and decoded destinations. The verifier rejects
one opcode mutation in each new helper.

Proof of change: For the two newly selected complete FDEs, one is raw
equal (81/81 bytes). The other has 121/124 raw bytes equal. Its
R_X86_64_PLT32 field at offset 32, width 4 and addend -4 accounts for the
three differing bytes. All 120 unmasked bytes agree. The linked target
resolves to the local release body. The 0x158 behavior agrees, while the
complete error drop function remains outside the comparison. Across
these two helpers the result is one raw, one normalized only and zero
unmatched. The already registered three callers receive no new body credit.

Runtime logs: [Validation output](validation.txt), [object extracts](rebuilt.hex)
and [records](records.json) preserve the options and raw comparison evidence.
The linked caller displacements were checked against the destination bodies
and tables separately from the object relocation comparison.

## Limits

The ALO and priority names are interpretations from the action routing
evidence. The field checks and destination offsets are observations. The
Rust API receives a classified inner value for MultiSig and rejects
out-of-domain indices. The full error destructor, container ownership,
remaining delay scheduling, other dispatchers, whole ELF and the total
component denominator are open. No gate change is requested. The next
question is which delayed-action timing helpers consume the same fields.

## Replay weight comparisons

The [caller probe](../RE-005-node115-action-signing/expiry.py) reaches
`0x36c5a80` through `0x64e4f20` on an expired action. Its MultiSig and
Hip3Deploy arms use `0x64e8f98` and `0x64e8fa0` respectively. To compare
the three complete FDEs, run the following command from the repository root.

```sh
python3 -B research/work-items/RE-010-node115-action-delay-bindings/weight.py
```

[weight.rs](weight.rs) is a separate native layout experiment. Its opaque
payloads and the names of the inner variants are inferred. The active
`action-wire::replay` module uses only the observed offsets. Two independent
rustc 1.95.0 builds, edition 2021, opt-level 3 and overflow checks enabled
produce [weights.hex](weights.hex). [weights.json](weights.json) preserves
all three complete target bodies, rebuilt extents, object relocation
records and the inner table.

| FDE | Rebuilt bytes | Target bytes | Comparison |
| --- | ---: | ---: | --- |
| 0x36c5a80..0x36c5af8 | 116 | 120 | Extent differs in the dispatch with the saturating sum |
| 0x3d38680..0x3d386bf | 55 | 63 | Extent differs in the nested product and overflow check |
| 0x37bdec0..0x37bdf60 | 160 | 160 | 156 raw bytes agree, all 156 non-relocation bytes agree |

The last body's PC32 field at +0x73 targets the table at `0x79c3d4`.
All seven table relocations resolve to the same in-function offsets as
the signed target entries after subtracting the entry offset from the
object addend. The corresponding enum layout in Rust needs an additional
level around the seven inner possibilities. A flat eight-way shape gave
126 bytes and a nested layout with the count at +0x20 gave 135 bytes.
The observed separate count at +0x28 matches the nested rows fixture.
This establishes one compatible layout. It does not establish all fields.

These three additional comparisons yield zero raw, one normalized and
two unmatched. The mismatches have no masks or aligned byte credit.
Across both experiments the five selected new FDEs therefore have one
raw match, two normalized-only matches and two unresolved extents.
All five have one canonical entry each in the comparison registry.

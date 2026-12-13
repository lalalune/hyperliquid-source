# RE-010 · Replay weight dispatcher and recursive MultiSig weight

The component is `action-wire`. This packet tests two previously unmatched
complete functions from Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The working tree is based on `043140db1f03cf49f10d462436a5f385ad28abb3`.

## Question and method

Can the previous 116-byte dispatcher and 55-byte MultiSig candidate
reproduce the whole target extents, including the extra saturation checks?
The [original mismatches](../RE-010-node115-action-delay-bindings/weights.json)
are retained. This experiment reuses the previous Rust enum layout and
Hip3Deploy implementation in [weight.rs](../RE-010-node115-action-delay-bindings/weight.rs).
[arithmetic.rs](arithmetic.rs) changes the reference count sum and the
recursive product in a separate clean build. The public Rust implementation
continues to express the equivalent saturating operations directly.

The reference branch adds the words at +0x40 and +0x20, performs two
conditional moves on the carry result, divides by 20 and adds 1. A checked
sum with a saturating fallback reproduces both conditional moves. The
recursive arm reads the action pointer at wrapper +0x18 and clamps the count
at +0x10 to at least 1. The product tests overflow and whether the low word
is nonzero before the fallback. Keeping both operands as NonZeroU64 and
checking the product before saturating reproduces this control flow.
These are compatible source expressions. The original source is unknown.

## Evidence

Change types: non-ui

Proof of change: [records.json](records.json) retains both target bodies,
raw differences, object relocations, fixture and object hashes, the 92
target table entries and all object table relocations. [rebuilt.hex](rebuilt.hex)
holds the concatenated, unmodified object bodies. Each registry ID replaces
its previous extent mismatch once.

| Exact FDE | Raw bytes equal | Bytes equal outside relocations | Object fields |
| --- | ---: | ---: | --- |
| 0x36c5a80..0x36c5af8 | 108/120 | 108/108 | PC32 +0x1a, GOTPCREL +0x3b and +0x74 |
| 0x3d38680..0x3d386bf | 59/63 | 59/59 | GOTPCREL +0x0a |

Each field is four bytes with addend −4. The target table is at 0x79b6e0.
For entry i, subtracting 4i from the object addend gives the target
destination relative to the function start. All 92 agree. Slots 0x64e8f98
and 0x64e8fa0 resolve to 0x3d38680 and 0x37bdec0. Slot 0x64e4f20 resolves
back to 0x36c5a80. The verifier checks all four encoded displacements and
the three GOT targets. The Hip3Deploy object and relocation still match
the prior experiment and receive no additional credit.

Test results: Two independent rustc 1.95.0 builds use edition 2021,
opt-level 3 and overflow checks. Each reproduces the same object, passes
14 cases from indices 24 and 52 of the [instruction-model corpus](../RE-005-node115-action-signing/weights.tsv)
and rejects two opcode mutations, four one-byte binding shifts and 92
incorrect table destinations. The test executable contains only rebuilt
Rust. The captured node is read as data.

Runtime logs: [Offline validation](validation.txt) records the Rust tests,
body comparisons and rejection counts. Reproduce from the repository root.

```sh
d=research/work-items/RE-010-node115-action-weight-dispatch
python3 -B "$d/verify.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

These two normalized-only matches close the prior weight extent gaps.
They do not establish ownership of opaque payloads, the entire replay
caller, final linked layout or whole-component identity.

## Registry check

Registering the two recovered extents moved the aligned first-party
window count from 4,610 to 4,612. The fixed count in
`tests/test_first_party_byte_census_115.py` failed with
`AssertionError: 4612 != 4610`. Both first-party count assertions must
include the two newly aligned bodies for this verification to pass.
No comparison logic or dependency count changes are needed for this pair.

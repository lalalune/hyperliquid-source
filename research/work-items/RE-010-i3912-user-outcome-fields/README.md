# RE-010 · #3912 · UserOutcome amount and ID validation

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `c25ade009`. Starting after the [entry guards](../RE-010-i3912-user-outcome-vault-lookup/README.md),
which checks run before the first operation-specific input call, and
which bytes are initialized on a missing outcome or question?

## Observations

In the [earlier handler study](../RE-010-node115-user-outcome/README.md),
the direct missing-ID errors were described as carrying the offending ID.
In fact the two stores of the ID are on the success paths only. Neither
missing-key tag carries an initialized ID. The IDs in the dispatch
model's host diagnostics can still help identify the failed request.

| FDE | Key | Map relative to spot | Singleton key offset | Success ID store | Miss tag |
| --- | --- | ---: | ---: | --- | ---: |
| 0x469b0b0..0x469b13d | outcome | 0xd8 | 0x98 | 0x469b0e6 | 252 |
| 0x469b4b0..0x469b53a | question | 0x120 | 0x70 | 0x469b4e3 | 253 |

The empty, unequal singleton, and failed probe branches converge on
0x469b12c or 0x469b529. Each writes only the first two bytes of the
112-byte result. A hit writes 418 and the u64 at +8. The verifier fills
the output with 0x55 or 0xaa immediately before lookup and compares
every byte on return. Both IDs take values zero and u64::MAX.

For action 79, after vault admission, all three 2,541-byte bodies
(0x283b5b0, 0x567c830, 0x567d220) agree. Only absent merge amounts
skip both decimal calls. Present strings above 100 bytes reject with
344 and a reference to the original string record. At 0x283b811 the
scaler gets mode 0 and precision 5. The multiply, rotate and comparison
at 0x283b824 accept multiples of 100,000, including zero. Other scaled
values give 340. Parsing and scaling precede every ID lookup.

| Variant | Lookup order | First operation-specific callee |
| --- | --- | --- |
| SplitOutcome | outcome | 0x3c068c0 |
| MergeOutcome | outcome | 0x3c00bd0 |
| MergeQuestion | question | 0x3c01190 |
| NegateOutcome | question, then outcome | 0x3c01a40 |

## Evidence

Change types: non-ui

Proof of change: The [wire type](../../../src/action-wire/src/user/nested.rs)
previously exposed the four payloads without field admission. Its new
[check_fields method](../../../src/action-wire/src/user/outcome.rs)
accepts a converter and a map predicate, preserves the first error,
and retains the original oversized text. The [Rust replay](../../../src/action-wire/tests/outcome_fields.rs)
uses the l1-shared decimal scaler on known parsed values.

Test results: [verify.py](verify.py) interprets #115 instructions via
the existing static signing model and verifies all five FDE extents.
The 972 [rows](fields.tsv) per copy include 128 handoffs, 106 invalid
outcomes and 90 invalid questions. Each copy reaches all 39 instructions
in each ID helper. The trace letters P, S, Q and O record parsing, scaling,
question lookup and outcome lookup. A dash means no calls. The mask uses
bit zero for outcome and bit one for question membership. Changing the
length threshold, precision or either missing-key tag fails comparison
in each of the three copies.

Runtime logs: [Offline verification](validation.txt) includes the FDE
hashes, static case counts, mutation results and Rust test output.
Only the independent reconstruction ran. Reproduce on Linux x86-64
with Python 3.12 and rustc 1.95.0.

```sh
d=research/work-items/RE-010-i3912-user-outcome-fields
python3 -B "$d/verify.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path src/action-wire/Cargo.toml --test outcome_fields
```

The parser and scaler replies are controlled at their call boundaries
in static replay. The hash and multi-entry probe are controlled too.
Empty and singleton paths run through the native key comparisons.
The replay stops at the handoff, before quote or balance operations.
The two helper extents and three caller extents remain unmatched by
compiled Rust. No window registration or gate change.

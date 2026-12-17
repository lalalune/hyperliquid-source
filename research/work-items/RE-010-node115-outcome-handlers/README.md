# RE-010 · OutcomeDeploy authorization, metadata and settlements

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`. Static, offline analysis.
The bounded question is which caller, venue and outcome records control
the operation selected by central arm 90, and which effects precede the
downstream exchange calls. The implementation is in
`src/action-dispatch/src/{outcome,accounts,selection,lib}.rs` with
`src/action-dispatch/tests/outcome_handlers.rs`. New work is MIT.

## Observed path

* Tag 0xe0 selects 0x2bdb13b. The router advances the action pointer by
  eight and calls 0x2c15b40. After the two common checks the wrapper passes
  the original 20-byte caller to 0x283c2d0 at 0x2c15e75. Byte +0x42ac
  selects 0x108 before the lookup at 0x3c09c90. A venue name longer than
  100 bytes returns 0x158. The empty name requires a zero caller and
  returns a zero deployer without entering the authorization switch.
* 0x420e150 walks exchange +0xd8 +0x140 in key order. It compares length
  then contents, testing value +0x4c on the first matching record.
  A missing or inactive venue returns 0x191 with the same message.
  The address key of this record becomes the deployer. The permission
  map at value +0x18 is searched by 0x469dfb0 and 0x4558fe0.
* Both switches use the qword at tag +0x20. A clear high bit selects
  operation 8. Otherwise XOR with bit 63 gives the table index.
  `verify.py` checks each signed-relative cell of 0x7b3714 and 0x60aefc
  and its instruction destination. The 13 labels are interpretations
  correlated with `src/action-wire/src/user/nested/outcome.rs`.

| Operation | Named venue requirement at 0x3c09c90 | Entry in 0x2c59960 |
| --- | --- | --- |
| 0 standalone | reject 0xef | 0x2c599c7 |
| 1 question | reject 0xef | 0x2c59e80 |
| 2 settle outcome | matching owner and caller is owner or permission 3 | 0x2c59cfe |
| 3 settle question | matching fallback owner and caller is owner or permission 4 | 0x2c59d77 |
| 4 outcome description | reject 0xef | 0x2c59a94 |
| 5 associate | reject 0xef | 0x2c59eaa |
| 6 question description | reject 0xef | 0x2c59ed4 |
| 7 template | reject 0xef | 0x2c59ded |
| 8 template group | reject 0xef | 0x2c59ff7 |
| 9 standalone from template | owner or permission 2 | 0x2c59b26 |
| 10 question from template | owner or permission 1 | 0x2c59f46 |
| 11 associate from template | owner or permission 0 | 0x2c599f1 |
| 12 sub-deployers | owner only | 0x2c59b09 |

* Direct settlement resolves the ID at tag +0xb8 through 0x469b020
  and 0x4716e60. Question settlement resolves tag +0x58 through 0x469b140
  and 0x4716fe0, then follows question +0x30. Missing IDs give 0xfc or
  0xfd with the ID. A missing linked record gives 0x193 reason 8.
  Outcome +0x78 equal to 2 takes this latter path for direct settlement.
  The question path uses only the low bit. A set bit selects the address
  at +0x79, a clear bit selects zero. Owner mismatch precedes permission.
* For nonzero deployers byte +0x2aa must be enabled. The user class
  at +0x3c from 0x2a8a770 uses the resolved deployer, even when zero.
  Class 4 checks +0x7b8, classes below 3 pass and the rest check +0x7b9.
  Failure is 0x185. Only then does 0x2c59960 test +0x2a8 for 0x193
  reason 7. The 0x1a2 result becomes tag 0x0e, errors take tag 0x0f.
* Operations 0, 1 and 5 enforce a 100-byte name limit before the exact
  nine-byte prefix at 0x79d2d9. Operation 1 checks the fallback via
  0x3675d70, then at most 100 children at stride 0x30. See also the
  [namespace study](../RE-001-node115-outcome-template-namespace/README.md).
  Operations 4 and 6 check ID existence before replacing a description
  of at most 3,000 bytes. 0x3c08910 writes outcome +0x58 and 0x3c08d00
  writes question +0x18. Neither replacement checks the template prefix.
* 0x2c59b09 caps operation 12 at 100 rows. 0x2321e30 advances by 22.
  0x3c06ca0 resolves the deployer record and 0x469eb80 edits a copy.
  Row +0 controls insert or remove, +1 is permission and +2 is address.
  The count changes at 0x3709089 and 0x390328d confirm the two directions.
  An identical permission/address pair fails even when the flag changes.
  The per-permission cap of three applies to the final sets, after every
  row. 0x3c06f6f skips replacement on error. 0x3c07314 copies the
  successful map back to value +0x18.

## Settlement conversion and ordering

0x2c5ecb0 reads a 0x98-byte record starting at tag +0x28 or in a
question's child list. ID +0x90 is tested first. Name +0x30 and
description +0x48 are bounded to 100 and 3,000 bytes before comparing
them to outcome +0x40 and +0x58. Both side lengths at +0x70 and +0x88
are bounded to 100 before 0x2e2fb30 compares both names. 0x421e4e0
passes the fraction string to 0x43099f0 and converts its decimal to a
double via 0x5c44b40. Details at +0x18 are bounded to 3,000. For owner
byte 1, details must be empty and the handler substitutes the eight
bytes at 0x2c5f286. The remaining records retain supplied details.

For operation 3, 0x3675dd0 checks both lengths before the question
name and description comparisons. 0x2c5b6ec caps the list at 100.
0x2784fc0 through 0x2cfb5e0, 0x2360b40 and 0x294df30 converts rows in
input order. The 0x98 stride is explicit at 0x238a501. 0x2c5b7b0 compares
the resulting map size to the source count. Duplicate IDs fail here.
0x2c5be90 iterates in key order, testing membership in question +0x38
before each zero or one test. It rejects a second winner, an absent
winner and incomplete coverage. 0x2b7f400 emits zero prices before the
one-price record. 0x2c5c997 calls 0x2c5bac0 in that order.

0x2c5bac0 requires a finite price between zero and one inclusive.
0x3c08e50 resolves an optional question via the index at +0x48.
It refuses direct fallback settlement. A one-price named outcome
requires exactly two IDs in the sequence of fallback and remaining
outcomes collected by 0x3d6e060. On status 0x25 from 0x2c20a90 it then
calls that helper for the fallback at price zero with empty details.
Any other status sets +0x2a8, signals diagnostic 4, inserts a nonzero
deployer in +0xb78 and returns 0x155. Earlier effects survive.
The separate [exchange copy](../RE-010-node115-exchange-outcome/README.md)
uses a different entry. This path is verified against 0x2c5bac0 itself.

## Projection and limits

The Rust model uses ordered maps of logical records, detached byte strings
and typed continuations. References into child rows use the main byte length
plus the child's byte offset. Invalid decoded tags, malformed referents and
invalid row shapes are host errors. A native 0x158 rejection retains only
its code here. Decimal syntax and conversion use the locked rust_decimal
implementation with exact parsing and binary64 fallback. Equivalence for
all decimal inputs is open. The class, association and current-record maps
must come from a coherent state snapshot.

`State::settle` executes the ordered calls using a supplied implementation
of 0x2c20a90. It rechecks association state for each item. The continuation
owns balance changes, removal of settled records and history. Registration,
template expansion and token creation after the recovered guards also
remain continuations. No execution of a captured artifact, runtime fixture,
relocation match, full-component identity or progress-gate change is claimed.

## Offline checks

Python 3.14.10 and Capstone 5.0.7 decoded 64 complete FDEs anchored
to the digest above. Each recorded instruction is checked by operand
and size, then individually corrupted. All 2,039 corruptions were
rejected. The arm cell, 27 RELATIVE slots and 49 data items including
26 operation cells were checked separately. No byte masks are used.
The raw site bytes, offsets and complete FDE digests are in `records.json`.
The denominator here includes callees beyond the dispatch inventory.

Rust 1.95.0 passed 109 dispatch tests per profile, including 12 new tests,
strict Clippy, 64 action-wire tests, 53 exchange tests and 10 serial
rebuilt-node integration tests. The first exchange build saw a concurrent
module declaration for twap_order ahead of its implementation. The failed
build is retained alongside the passing retry after that file appeared.
The log prefixes for the checkout and home directory are redacted.

```sh
e=research/work-items/RE-010-node115-outcome-handlers
python3 -B "$e/verify.py"
for crate in action-dispatch action-wire exchange; do
  cargo test --offline --locked --manifest-path "src/$crate/Cargo.toml"
done
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --release
cargo clippy --offline --locked --manifest-path src/action-dispatch/Cargo.toml --all-targets -- -D warnings
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test e2e_node_runtime -- --test-threads=1
(cd "$e" && sha256sum -c MANIFEST.sha256)
```

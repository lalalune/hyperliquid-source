# RE-010 · USD class transfer dispatch and balances

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The reconstruction and offline comparison code are MIT. All addresses
below refer to this artifact.

## Question and scope

Which account, direction and amount reach the shared ledger from tags
0xb9 and 0xc1? What fails before a balance can change?

The integrated implementation keeps the existing
`HandlerArgs::UsdClassTransfer` result for arms 51 and 59. The handler
in `src/action-dispatch/src/class_transfer.rs` validates the direction
after the send restriction. `Admission::resume_account` in
`account_preparation.rs` checks the DEX zero root before settlement.
The integrated tests feed the same decoded cases to this interface and
check live ledger effects in both directions.

The [original description](initial-README.md), [input hashes](initial-inputs.sha256),
[manifest](initial-MANIFEST.sha256) and [offline log](offline.log) record the
earlier `Transfer::UsdClass` probe. Only the fixture interface was adapted
for this integration. The table, instruction records and control cases are
unchanged. Use [inputs.sha256](inputs.sha256) for the integrated code.

## Observations

* Table 0x609f00 leads through 0x2bdb0f9 and 0x2bdaf9a. Both arms
  pass tag +8, insert key (2, 0), then use the resolved user at
  0x2c202b0 and 0x2c206b0. Arm 51 copies the original user before
  calling 0x23989e0. Arm 59 passes the original by reference at
  0x239d920. The following offsets are relative to the tag.
* Arm 51 loads the length at +0x18. Above 100 bytes, 0x158 carries
  the header address. The call through slot 0x64e50c0 reaches
  0x44c83f0. Empty text gives 0x146. The searcher receives the 11
  literal bytes at 0x7d2e90, `subaccount:`. The iterator at 0x3da8440
  starts with two pieces left and returns the whole remainder on
  the second call. Only a split prefix goes through 0x44e55a0.
  This trims trailing Unicode whitespace. The untrimmed suffix goes
  to 0x150d640 first. A bad address (0xbb) precedes a bad decimal.
* The amount goes to 0x43099f0 and then 0x421e9d0 with mode 2 and
  precision 6. The traces include half-even conversion, zero, negative
  input rounding to zero and the last accepted integer 2^63 − 2.
  A parsed sub-account requires the original caller as the indexed
  owner at 0x2c00d20. A miss or mismatch writes 0xeb followed by the
  caller and account. A match replaces the copied key. Explicitly
  naming the original caller still performs this lookup.
* Arm 59 checks the qword at +8 against 0xccccccccccccccc before
  looking up the account class. At or above that value 0x154 includes
  the input. The direction byte is at +0x10 here and +0x48 for arm 51.
  Both use the chosen account's class at +0x3c from 0x2a8a770.
  Classes below 3 pass, class 4 requires exchange +0x7b8 and the
  rest require +0x7b9. The rejection 0x185 precedes 0x108 at +0x42ac.
* At 0x2c037e7 the call to 0x2a82ea0 receives DEX zero and the flag
  XOR one. Mode zero debits spot, mode one credits it. This bypasses
  the preparation sweep and propagates the actual return code. At
  0x2a830a3 a vault must have a zero DEX token and a nonzero byte at
  vault +0xb7, else 0x15. Missing DEX zero takes the unwrap at
  0x2a83883 with 0x156. The Rust interface exposes `MissingDexRoot`
  for that fault. The two ledger directions reuse the
  [balance and reserve calculations](../RE-010-node115-account-ledgers/README.md).
* On success 0x2c03901 supplies event variant 13 with a floating
  amount divided by 1,000,000 and the original direction. The table
  at 0x7bf998 takes 0x3fbb3a4 in 0x3fbb2a0 and releases the one-user
  vector. The interpreter checks allocation and release sizes.

## Comparison and limitations

[Dispatch rows](cases.txt) contain arm, text hex (empty is `-`) or
integer, direction, owner fixture (absent, caller, alias), class and a
three-bit mask for +0x7b8, +0x7b9 and +0x42ac. The remaining fields
are status, account, ledger mode and amount or error payload. Of 586
rows, 154 reach a successful leg. The rest cover nine error tags.

[Balance rows](balances.txt) use path 0 for a plain user transfer,
1 for a registered sub-account and 2 for the system arm. The next
fields are direction, initial DEX base, amount in units, status,
final base, aggregate, total, hold, entry notional, secondary counter
and index touches. The verifier passes the observed register arguments
into the earlier ledger interpreter on a separate heap, then returns
the observed status to the parent. It checks 108 successes and 60
rejections (24 with 0x34 and 36 with 0x106). The Rust replay uses
one live account state for both layers. Separate controls test vault
inclusion, missing roots, malformed flags and truncated views.

The offline reader interprets the integer decimal parser, scaler,
split, trim, hex decoding, singleton owner and class probes. Hooks
supply the override, set insertion, shared admission success, allocator,
C memory primitives, address diagnostic objects and failure of the
floating fallback for the selected invalid inputs. The ledger subset
uses the prior no-position margin and map hooks. Inputs supply coherent
classes and a valid root except in explicit fault cases. The tests
exclude other float fallbacks, lazy initialization, multirow hash
collisions, the optional context producer at 0x421dc00 and unwind
behavior. Noncanonical direction bytes can reach other native modes
and are outside the decoded boolean domain. The view returns
`InvalidReference` at the flag offset in this case. These results
carry no new compiled-body or component identity credit.

## Evidence

Change types: non-ui

Test results: The integrated dispatch crate passed 250 tests in each of
the debug and release builds. The [integration log](../RE-010-node115-dispatch-followup/tests.log)
records these runs. The earlier probe results and its initial hash failure
are preserved in [the original report](initial-README.md).

Proof of change: [Verifier](verify.py), [source digests](inputs.sha256) and [records](records.json) bind 77 exact FDEs, 22 direct calls, 21 slots in the parent and nine in the ledger. The traces visit 3,616 instructions in 50 of those FDEs. Six injected ledger rejections, 16 vault cases and 17 single-byte mutations check the boundaries.

Runtime logs: [Offline results](offline.log) include tool versions, commands, comparison output and test results. The parent and vault probes interpreted 1,252,511 instructions and the ledger interpreted 69,576. No captured executable was launched. Dependency warnings are omitted.

## Replay

```sh
e=research/work-items/RE-010-node115-usd-class-transfers
sha256sum -c "$e/inputs.sha256"
python3 -B "$e/verify.py"
python3 -B -m unittest -v tests.test_action_dispatch_closure_115 tests.test_action_dispatch_callsite_graph_115 tests.test_action_dispatch_transfer_handlers_115 tests.test_action_dispatch_signer_and_transfer_handlers_115
cargo clippy --offline --locked --manifest-path src/action-dispatch/Cargo.toml --all-targets -- -D warnings
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml
cargo test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml
cargo test --offline --locked --manifest-path src/vaults/Cargo.toml
(cd "$e" && sha256sum -c MANIFEST.sha256)
```

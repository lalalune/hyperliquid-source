# RE-010 #3912 · Main DEX changes from four global votes

Component `action-wire`. This covers four arms in each of the three
[remaining executor bodies](../RE-010-node115-action-wire-binary-inventory/to-match.tsv).
The implementation is in the existing [exchange consumer](../../../src/exchange/src/global_actions.rs).
Base c61cea28a2b9. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. No captured process or chain action.

## Observed paths

All three FDEs save the vote in r15. The first word selects an arm via the
114-entry signed-relative table after subtracting 20, with underflow
mapped to 77. The short names below use the [wire selector records](../RE-005-node115-global-votes/selectors.tsv).
The [offline log](offline.log) gives the twelve arm addresses, calls, refusal
blocks and successful returns.

| Word | Key | Input at +8 | Check before lookup | Main DEX write |
| ---: | --- | --- | --- | --- |
| 29 | k | bool | none | byte +0x508 |
| 31 | m | u64 | none, both limits checked after lookup | qword +0x4b8 |
| 35 | q | u64 | below 0x0ccc_cccc_cccc_cccc, else status 0x154 and the qword at output +8 | qword +0x4c0 |
| 78 | jj | u8 | below 51, else status 0x42 and the byte at output +2 | byte +0x509 |

The DEX collection is at owner +0x7c0 in 0x28cd7a0 and 0x538cd30, and
+0x1330 in 0x5397b50. Each arm calls slot 0x64e6ad8 with index zero.
The ELF relocation resolves to 0x446b3f0, which checks the length at +0x10
before indexing 0x510-byte rows through +8. All successful stores join a
return of 0x1a2. For q and jj a refusal bypasses the lookup. For m the
lookup comes first. A value at or above the same numeric limit as q
returns 0x154 with the rejected value. Otherwise the inclusive cap is
1,000,000,000,000 on chain 3 and 5,000,000,000,000 elsewhere. Larger
values return 0x40. Neither refusal writes the row.

## Interpretation and limits

The offsets identify the existing [auto-deleveraging flag and remaining shortfall](../../../src/exchange/src/dex_risk.rs),
[withdrawal fee](../../../src/action-dispatch/src/withdraw.rs) and
[cross leverage cap](../../../src/exchange/src/margin_acceptance.rs).
The Rust model stores the fee on the main clearinghouse. It does not
connect this projection to the separate hl-node ledger or replay blocks.
An absent main row takes the native unwrap failure. The Rust API reports
`MissingMain` with no status, following its existing handling of non-returning
paths. The API widens the rejected byte to u64 for its detail field.

These are selected branches in three unmatched functions. No whole-body,
unwind or identity credit is requested. The [original selector and admission
rules](../RE-010-node115-exchange-global-vote/README.md) are unchanged.

## Reproduction

```sh
p=research/work-items/RE-010-i3912-global-main-dex-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
cargo +1.95.0 test --manifest-path src/exchange/Cargo.toml --locked --offline \
  --test global_actions --test global_main_dex_115 --test cap_markets_vote_115
cargo +1.95.0 check --manifest-path src/exchange/Cargo.toml --locked --offline --tests
```

The verifier checks all table targets for instruction boundaries and rejects
changes to the leverage threshold, GOT displacement, destination offset and
error tag in each executor. The Rust tests cover all 256 leverage inputs,
both shortfall caps, the numeric limit and its neighbors, zero and maximum values, independent writes,
and which error is returned when no main row exists. The log retains test
results and omits dependency build messages and warnings.

# RE-010 #3912 · Deposit, spot dusting and validator rebalance keys

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 289d42beebe. Static reads and offline interpretation only.

## Who owns these readers?

The [R1 review](../RE-001-node115-ownership-rules/effects.tsv)
proposed seven strong and ten probable moves. [verify.py](verify.py)
checks the executable paths in [target.log](target.log). Each path
starts at a selector and lists callers in outward order. The final
caller loads the same name table that the selector supplies on error.

| Payload | Readers | Evidence |
| --- | ---: | --- |
| CDepositAction2 | 7 | Each direct parent references the wei table and a visitor whose formatter names struct CDepositAction2 at 0x7da093. |
| SpotUserAction | 5 | toggleSpotDusting is the sole variant. The outer Action readers at 0x2b84370, 0x2b817d0, 0x36b6980, 0x36b8c90 and 0x4d3f940 each call through two intermediates. |
| ValidatorL1VoteAction::E | 5 | The caller two levels out loads all five field names. Every length branch from 5 to 20 lands on an instruction boundary. |

The checks cover 1,098 inputs, including prefixes, changed characters,
other names and extra suffixes. The probes check identifier results
and diagnostic arguments. Error construction and borrowing ASCII
are modeled. All 3,654 bytes already matched under assets or staking.
The comparison replays the 99 four-byte placement fields from the
unlinked candidates, checks exact byte equality, flips each field
individually and checks the existing unwind comparisons. Nothing
is masked after placement. This does not bind the entire call graph.

## SignedBody inputs

[forms.py](forms.py) supplies selector zero and synthetic MessagePack
to 0x38d96c0. The [504 records](forms.tsv) preserve both the written
body and the named encoding. The reader also checks the written
body on the way back. The [Rust tests](../../../src/action-wire/tests/written_bodies_115.rs)
check the same inputs through SignedBody. NamedAction retains its
canonical input contract.

| Action | Accepted | Refused with 0xc0 |
| --- | ---: | ---: |
| cDeposit2 | 54 | 36 |
| spotUser | 22 | 64 |
| validatorL1Vote | 209 | 119 |

The cases include binary and text keys, integer key widths, signed and
unsigned amounts, all 120 orders of the five E fields, missing and
repeated fields and address lengths. Nonnegative integer amounts are
accepted even in signed encodings. The buffered key reader accepts
ordinal zero for wei and toggleSpotDusting and six for E. The other
validator variants keep their existing decoding scope. No full gate
changes. The [inventory](../RE-010-node115-action-wire-binary-inventory/)
leaves nine functions unmatched and includes a new undecided candidate
at 0x299f1c0 outside the count.

## Replay

~~~sh
p=research/work-items/RE-010-i3912-deposit-dusting-rebalance-115
python3 -B "$p/verify.py" | diff - "$p/target.log"
python3 -B "$p/forms.py"
cargo +1.95.0 test --manifest-path src/action-wire/Cargo.toml --locked --offline -j2
python3 -B research/work-items/RE-010-node115-action-wire-binary-inventory/inventory.py --check
~~~

The [offline log](offline.log) begins at test execution.

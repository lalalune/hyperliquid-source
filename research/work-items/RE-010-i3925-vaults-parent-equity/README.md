# RE-010 #3925 · Parent vault equity in two #115 walks

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference f1f4b72c76e. The captured file is read as data. No captured code runs.

## Question and evidence

The [equity walk](../RE-010-node115-vault-equity-walk/) supplied amounts
through a hook. Do the summary and follower walks still agree on which
accounts to value when the amount calculation runs against trading state?

[The replay](parent.py) uses the same persistent heap and boundary models
as the [position probes](../RE-010-i3925-vaults-position-equity/). It
copies the 184-byte vault after every operation from creation onward
in four three-market scenarios. Only the relationship field of that copy
changes. It gets tag 2 and a three-key leaf with accounts a1, c1 and c2.
The original vault's address, followers and their changing weights stay
intact. A synthetic parent tests the reader independently of how a parent
gets created. Every original trading trace still compares to its fixture.

Both walks enter the authenticated amount FDE at 0x44a9430. The replay
checks the three context pointers and the sequence of 20-byte keys at
each entry. The amount function runs through the same Main and spot lookups
as in the original fixture. The child accounts have no vault rows.

| Entry | Input | Observed account order | Calls |
| --- | --- | --- | ---: |
| 0x44aad40 | Parent | Stored account at +0x8c, a1, c1, c2 | 95 |
| 0x44ab020 | Parent with follower b0 | Same four, before multiplying by weight | 95 |
| 0x44ab020 | Parent with absent follower 35 | None | 95 |
| 0x44aad40 | Change tag to 1, keep leaf | Stored account only | 95 |
| 0x44ab020 | Same change with follower b0 | Stored account only | 95 |

At 0x44ab164 and 0x44ab363 the follower projection calls the amount
function, then 0x44ab3f5 multiplies the result by the weight. For example,
after a1 deposits 500,000,000, the combined amount stays 602,000,000,000
and b0's projection falls to 401,333,333,333. The
[vectors](../../../src/hl-node/tests/data/vault_parent_equity_115.tsv)
record a dash before creation and then signed total and projected units
separated by a colon. The Rust replay checks TVL, the follower's decimal
amount and the web total at unit quote price. The cached HTTP response test
checks the sorted addresses, an empty parent, missing child cash and a
closed child.

## Controls and persistence

Changing either tag comparison from 2 to 3 or either address displacement
from 0x8c to 0x8d breaks the account trace in the corresponding walk.
In two separate cash-only heaps the first child overflows in opposite
directions. The walk reports once, saturates and continues with the next
two children, returning 53 and −23. The Rust checks also replay the
[earlier self-key observation](../RE-010-node115-vault-equity-walk/).

The local checkpoint initially stored no relationship or separate account
address. This blocked a restart test of Locus.vlt. In the named
[checkpoint fixture](../RE-009-node115-abci-named-checkpoint/populated.rmp)
the key da has account 33 and children 03 and 09 (each byte repeated
20 times). The importer replaced 33 with da and projected all three tags
as normal. It now keeps the relationship, stored account and closed flag.
The local ledger appends an optional section for nondefault relationships,
distinct accounts and the local lending flag, keeping legacy bytes for
ordinary rows. Re-encoding rejects duplicate or unsorted keys. Tests
cover invalid tags, a missing row and every nonempty truncated prefix of
the new section. This is the reconstructed engine's local format.

The changes cover fresh equity queries when balances and markets are
available. The named state start still imports only a subset of account
state and permits only its existing limited action set. No new native
parent creation, child netting or loan accounting is claimed. Incomplete
local balances still fail the query. The two undecided function owners
and acceptance gates are unchanged.

## Reproduction

From the repository root with the locked offline Rust toolchain and the
[existing interpreter](../../../tools/x86_115.py). See [offline.log](offline.log).

```sh
p=research/work-items/RE-010-i3925-vaults-parent-equity
python3 -B "$p/parent.py"
cargo +1.95.0 test --offline --locked -j3 --manifest-path src/hl-node/Cargo.toml --lib -- vault sub_account subaccount ledgers state_start
python3 tools/run_tests.py --only tests/test_cloid_tracker_restore_115.py tests/test_node115_vault_equity_walk.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

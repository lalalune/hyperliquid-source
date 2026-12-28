# RE-012 #11361 · userRole: when an address is a `user`

- Component ID: info-api / hl-node HTTP server
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation (interpreted lookup and accrual), inference (what each call of `sites.tsv` is for)
- Scope included: the last step of `/info` `userRole`, after agents, vaults and sub-accounts
  ([RE-012-i11361-user-role](../RE-012-i11361-user-role/README.md)), and which calls add the row that it reads.
- Not included: whether #115 ever removes a row; the copies of the calls for the layout with the table at
  +0x14d8; the role that #115's response cache holds from an earlier block.

`verify.py` reads the ELF as data and interprets its functions on synthetic tables. `observations.txt` has the
replies and three one-byte controls. `sites.tsv` is written by hand; `verify.py` checks that it has every call.

## Findings

1. After the other three lookups `0x2b7cdb0` searches the table of users (+0x14d8, rows of 0x60 bytes, the
   address at +0x48). A row gives tag 1, `{"role":"user"}`, no row tag 0, `{"role":"missing"}`. Nothing in the
   row is read, and no address is special: the zero address with a row is a user.
2. The accrual `0x2a8a8e0` adds the row before it adds the amount. A move of nothing, or of less than a cent,
   makes a user.
3. 22 calls in 18 functions add a row in the layout of signed actions (`sites.tsv`, from
   [created.tsv](../RE-015-i3921-cum-ledger-writers-115/created.tsv)). They are the charge for an action, every
   accrual, the marks of sends, deposits and debits, the count of resting orders, a new sub-account, a token's
   genesis, the abstraction setting and two choices of a global vote.

## Implementation

`hl-node` has no such table. `Coverage::has_row` finds a row in what it stores already: the charged actions
(`replay.usage`), the accruals (`claims.values`) and the mark of an unpaid account. For this, accruals of 0 and
of tokens without a known price now leave an entry of 0 cents.

`missing` is answered only if every accrual was recorded since the first block, and none of these names the
address: balances, leverages, positions, resting and trigger orders, TWAPs, volumes of trades, stake, validators,
vaults, agents, builder fees, EVM accounts and system addresses. Such an address may have a row from a call that
`sites.tsv` lists as not recorded, so the request stays unanswered (500), as before. Other tables with addresses
are not looked at ([RE-011-i3918-node-state-reads](../RE-011-i3918-node-state-reads/README.md) has the list). A new last section of the ledger file says whether
accruals of 0 are in it. Older files are read as before and never give `missing`.

## Limits

- An answer `user` is wrong if #115 removes rows. No removal is known, but none was ruled out.
- A state that was not built from the first block has no `missing`.

## Reproduce

    python3 -B research/work-items/RE-012-i11361-user-table-role/verify.py
    cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib -- user_role cum_ledger ledgers
    cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test activation_fee --test agents
    bash research/work-items/RE-012-i11361-user-table-role/controls.sh

`controls.sh` puts one fault at a time into the Rust source; the tests must fail. `offline.log` is the recorded run.

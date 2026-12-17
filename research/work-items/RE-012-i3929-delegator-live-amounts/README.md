# RE-012 #3929 · Amounts in the delegatorSummary reply

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The base is `b47341eaa51e5ef53ecfd5031f6503e6ed416221`. Only the source-built
node ran, with synthetic accounts and loopback requests.

## Result

The HTTP and snapshot paths now use the same four quantities and the
[existing writer](../RE-015-node115-delegator-summary-json/README.md). The old
HTTP reply showed unscaled ledger words, a count of all users and no pending
amount. The old snapshot omitted users with only a delegation and always
supplied a zero pending amount. The separate delegations list is unchanged.

## Static evidence

The [route table](../RE-001-node115-integration-20261217/info-query-links/routes.tsv)
links request 27 to guard `0x2a5a490` and ready tag 30. Addresses here are ELF
virtual addresses. [Selected instructions](instructions.txt) and the replay
cover the following paths.

* Both calls through `0x64e7098` reach `0x3c3ae00` with the user and staking
  state. The first lookup at +0x268 retains two words, initially zero. The
  [withdrawal queue](../RE-008-node115-staking-withdrawal-queue/README.md)
  identifies them as pending wei and count. The +0x228 lookup supplies the
  staking balance. At `0x3c3b241` the reader subtracts pending wei and selects
  zero on borrow. It writes the available amount at +8 and the two retained
  words at +16 and +24. The first word comes through `0x64e7980` from the
  [checked delegated sum](../RE-008-node115-staking-identity-batch-5/README.md)
  at `0x4221a90`, including the zero result on overflow.
* At `0x2a5a5b8`, a missing native token selects the zero path at
  `0x2a5a86f`. The present path uses the index at +0x88 and a 0x158-byte
  token row. Byte +0x49 selects the binary64 unit at `0x7cab68 + 8 * decimals`.
  The scalar and packed divides at `0x2a5a67f` and `0x2a5a68d` apply it to
  the pending amount and first two amounts. The count is carried separately.
  The replay checks all 25 observed powers of ten.
* The ready table selects `0x2f0145e` for tag 30. Two 16-byte copies feed
  `0x2ef4290`, whose call at `0x2ef42e1` reaches the four-field writer
  `0x2ed8270`. The amount strings keep at least one fractional digit.

The reconstructed engine uses its existing HYPE-name rule for the native
token. The native registration fields, private layout, clock branches, lock
scheduling, malformed token indices and precision above 24 remain outside
this result. No full component or binary identity claim follows.

## Reproduce

Run from the repository root on Linux x86-64. Read the ELF as data.
`check.py` decodes the six complete FDEs and compares the selected instructions
and whole-body hashes against the retained transcript.

```sh
python3 -B research/work-items/RE-012-i3929-delegator-live-amounts/check.py
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test info_state --test offline_server_and_state_api --test staking_actions --no-fail-fast
```

For the before check, apply just the three test-file changes to the base.
The same tests cover delegation-only state, checked addition overflow,
per-user pending amounts and counts, non-default precision, a missing
native token, and two checkpoint restart cases. See [offline.log](offline.log).

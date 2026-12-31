# RE-012 #11361 · Spot markets and token metadata on a named restart

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base [041840c8b](https://github.com/lalalune/hyperliquid-source/commit/041840c8b72c7684e811fa7f2f22db0c972db2e3).
Components `info-api` and `node-runtime`. Addresses are ELF VAs.

## From a named file to the response

The old `spotMeta` arm could return only empty lists. Token names and
balances alone cannot supply the missing IDs, outcome associations,
fee shares or market visibility. The [new projection](../../../src/hl-node/src/state_start/spot_meta.rs)
uses the digest-checked start file. The actions currently admitted
after a file start leave this metadata unchanged. Each engine caches
the two serialized replies after successful projection. A failed load
does not fill the cache. A reopened engine starts with a new cache.
The ledger encoding is unchanged.

[verify.py](verify.py) starts with the synthetic
[orders checkpoint](../RE-012-i11358-state-file-cancels/orders.rmp).
The input and the [second outcome fixture](../RE-009-node115-abci-named-checkpoint/alternate.rmp)
have pinned digests. The static interpreter reads each variant through
0x422e674 and restores the compact state through 0x3c2e860.

The [named-file replay](../RE-009-node115-abci-named-checkpoint/README.md)
establishes two writer layouts. The expanded one inserts 0xb70 bytes
at +0x7c0. The metadata builder at 0x2667140 uses the expanded
layout. An earlier experiment put an empty lookup past the compact
state, which suppressed visible markets. The actual input is already
stored in the checkpoint.

| Exchange field 22 | Source instruction | Argument | Call | Writer |
| --- | --- | --- | --- | --- |
| Compact | 0x548110b | +0x3fc8 | 0x5481118 | 0x5677460 |
| Expanded | 0x54820bb | +0x4b38 | 0x54820c8 | 0x5677460 |

The replay checks both edges and the builder operand at 0x2667271.
Before the request, the expanded writer at 0x5481900 must recover
the complete original file. The [timed request](../RE-012-i11361-core-info-replies/README.md)
loads the exchange pointer at 0x2a49726 and the debug flag at
0x2a4972d. The replay supplies these inputs directly to the builder.
The [HTTP writer](../RE-015-node115-spot-meta-response/README.md)
at 0x2ef5c90 supplies the status at +0x88 and the body pointer and
length at +0x70 and +0x78. The capture is only read as data.

## What changes a reply

[replies.tsv](replies.tsv) records the exact bodies for 16 variants,
each with debug disabled and enabled. These are serialization fixtures.
No trading or economic consistency is assumed.

* `two`, `optional`, `noncanonical`. The smaller ID belongs to the
  second token. The replies order tokens by index, use USDC for
  index zero and preserve the other name, including escaping. The
  share divisor at 0x2667859 is 100,000. The tests cover 0, 8 and
  12,345. An absent deployer removes the label while leaving a null
  debug deployer and the deployment timestamp.
* `listed`, `unlisted`, `absent`, `other`, `tree`. A token names its
  markets through its own list. For a quote of zero the index must
  be present in `hyperliquidity.spot_to_range`, even in debug mode.
  A key mapped to null qualifies. An unrelated key does not. The
  one-key case reaches 0x2667ae8 and the 65-key case reaches
  0x2667ac0. The latter traverses the tree lookup.
* `twice`, `duo`, `quote`. Duplicate references survive sorting by
  market index. Each uses the referring token's canonical flag. A
  nonzero quote remains visible without the range key. Ordinary
  indices zero and one render as PURR/USDC and @1.
* `utd`, `tto`, `outcome`, `second`, `max`. The ordinary reply
  leaves out the marked token and its own references. Another token
  can still refer to the pair. Debug mode includes both. The two
  sides of outcome 1 have token names +10 and +11 and market names
  #10 and #11. The pair keeps its original index. Only the market
  name uses the additional index offset. At the largest u64 ID the
  token name is +18446744073709551615 and the market name is
  #18446744073609551615.

## Reproduction and limits

On Linux x86-64 from the repository root, with the pinned inputs,
Python 3.12 and Rust 1.95.0 available offline, run

```sh
p=research/work-items/RE-012-i11361-named-spot-meta
sha256sum -c "$p/MANIFEST.sha256"
unshare -Urn python3 -B "$p/verify.py"
export CARGO_NET_OFFLINE=true CARGO_PROFILE_TEST_DEBUG=0 CARGO_PROFILE_DEV_DEBUG=0
unshare -Urn bash -ec 'ip link set lo up
  export TMPDIR=$(mktemp -d /dev/shm/meta-XXXXXX)
  cargo +1.95.0 test --offline --locked --message-format short --manifest-path src/hl-node/Cargo.toml --test state_file_start --test info_state --test core_info_replies -- --test-threads=2'
```

The [restart regression](../../../src/hl-node/tests/state_file_start.rs)
builds the fixtures separately with the typed Rust codec. It also
requests missing and duplicate IDs, invalid market and token references,
and a changed start file. The local refusal statuses are safeguards.
They are not inferred #115 error responses. The test attaches the local
HTTP server directly to the reopened engine. The CLI still refuses
serving all APIs from partial state. Recorded production state,
arbitrary outcome shapes, synchronized serving and code identity remain
open.

[offline.log](offline.log) preserves a separate peer-restart failure.
The new metadata test passed in that run. The peer test reported a busy
data directory. With the same binaries and no change to locking or
timeouts, it passed three isolated runs and all three repetitions of
the 13-test set. The original failure remains unexplained. A separate
local merge with the five PR heads in the log passed 596 library and
22 integration tests.

## Interest from the same named spot state

The earlier handler assumed an empty interest store because the local
engine refuses the action that adds records. A named file already carries
`scl.meta.ta2`. At 5a9e3cb53 the first populated HTTP regression returned
`null` after restart. The path now shares the digest-checked metadata cache.
It keeps the stored dates, values and precision of eligible histories.
A missing market listing cannot erase unrelated daily records. The
file-start engine still refuses the actions that could change this store.

[interest.py](interest.py) feeds named states through the same reader
and expanded writer as the market comparison. It then interprets the
untimed read at 0x2a37270 with the reconstructed exchange, passing the
result and its live allocations to selector 0x2f00c30. Tag 55 reaches
0x2efbad0. The clock, allocator, byte operations and uncontended unlock
are modeled. The [seven replies](interest.tsv) all have HTTP status 200.

* An ordinary record and the same record with `ie` cleared return the
  same January 2 row. An absent token record reaches lookup 0x24c9760
  but skips projection 0x2343d20 and returns `null`.
* 0x2a37390 rejects token 9 outside a two-token array before checking
  its class. For a token in `outr.utd`, or linked by `outr.tto` with
  or without the matching outcome, 0x3c07600 rejects the class. These
  paths visit 0x29ec3c0 without consulting the record and return `null`.
  Inverting the class branch only in the interpreter gives the excluded
  token the normal history and hides the ordinary token.
* The [day projection](../RE-012-i11361-interest-reply/README.md)
  supplies additional exact bodies for a present empty history (`[]`),
  two date orders, precision 25 and the 20/21 and 64/65 boundaries.
  The HTTP regression reopens each directory. Replacing the start file
  before first read causes a local error. Restoring it lets the same
  engine retry. That local error is not attributed to #115.

From the repository root, run the preceding metadata checks plus

```sh
p=research/work-items/RE-012-i11361-named-spot-meta
unshare -Urn python3 -B "$p/interest.py"
unshare -Urn bash -ec 'ip link set lo up
  export TMPDIR=$(mktemp -d /dev/shm/interest-XXXXXX)
  CARGO_PROFILE_TEST_DEBUG=0 CARGO_PROFILE_DEV_DEBUG=0 cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test state_file_start --test info_state --test core_info_replies --test wired_info_routes --test info_flags_115 -- --test-threads=2'
```

This checks stored history on synthetic states. Live accrual, retention,
synchronization and general service readiness remain open. No acceptance
gate change.

## Gossip auction status from the named tracker

The consumer of spot precision at 0x2a57250 also needs state that
predates the first admitted block. It reads the optional auction vector
in Exchange field 53, `pt.gpa`. A fresh directory has no such vector.
A directory reopened from a file can have a present vector even when
no supported action creates one. The original handler returned null for
both. In the present empty case the #115 response is `[[],[]]`.

[auction.py](auction.py) checks both calls to the field writer 0x5676590.
The argument starts at +0x3858 in the compact form and +0x43c8 in the
expanded form. The writer takes the vector at +0x88, giving +0x38e0
and +0x4450. The timed and untimed reads both compare the first word
at +0x4450. The full read spans 0x2a57250..0x2a58032. Both paths
call 0x2f055b0 and use the quote at 0x3be5790 for populated rows.
Tag 53 selects arm 51, which calls 0x2f003b0.

* The addresses come from the previous winners at +0x45 within the
  80-byte rows. Switching the scalar load to +0x40 in the interpreter
  gives the swapped input's response on both paths. The five-row case
  reaches the four-row copy and the tail and preserves slot order.
* At 678,499,999 ns the second quote is 32.20677999. At 678,500,000 ns
  it is 32.10678999. The settled first row has an end price and no
  current quote. Moving the auction start into the future hides the
  current quote on the unpaid row as well.
* The [Rust handler](../../../src/hl-node/src/state_start/gossip_auction.rs)
  retains the immutable slots and token units in the same digest-checked
  cache as the other spot replies. It calls the existing bid quote with
  the engine clock and its sub-millisecond remainder on each read.
  An empty block advances the fixture to 800 ms. The HTTP reply changes
  to 20.00799999 and matches again after a restart.

The synthetic fixture originally has token indices 9 and 5 for only
two tokens. The [12 interpreted replies](auctions.tsv) use indices
0 and 1. The Rust regression separately checks local refusals for a
missing token and a bucket whose product overflows. These two local
errors are outside the target comparison. The interpreter models the
clock and the uncontended release. Bidding, changes of the stored
winner, contention and the synchronized node remain unproved.

Run the same offline integration command above and this additional
replay from the repository root.

```sh
unshare -Urn python3 -B research/work-items/RE-012-i11361-named-spot-meta/auction.py
```

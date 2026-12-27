# RE-009 #3923: what admits a signed action bundle before its actions

- Component ID: block execution (`src/hl-node/src/block_actions/bundles.rs`), issue #3923.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the three tables; reading of the code where marked.
- Scope: from the checked bundles of a block to the first admitted action. Excluded: the
  checks of the signatures before, the reply texts, and the begin and end steps.

`tools/x86_115.py` interprets the target. The node was not executed. No network, no key.

## Method

[`bundles115.py`](bundles115.py) uses the live state of
[RE-012-i11358-state-file-cancels](../RE-012-i11358-state-file-cancels/README.md) and its
`orders.rmp`.

- [`blocks.tsv`](blocks.tsv): 15 blocks, one after the other. The collect `0x5961480` maps
  the bundles of a block with `0x58679a0`. The row has the time, the bundles, the results and
  the SHA-256 of the state file that #115 writes then. `E/5: A/6 noop` is a bundle of E with a
  `noop` of A; the numbers are nonces, from the time of the block on. E and P are broadcasters.
- [`gate.tsv`](gate.tsv): the gate `0x3c3cfc0` alone, with the lists of actions that it lets
  in. F and J are signers of allowed validators, and J is in the jail.
- [`order.tsv`](order.tsv): the order that `0x548c8e0` gives the actions of a bundle. `*` marks
  an action inside a `multiSig`.

Stand-ins: the result of the signature checks, the error texts (`0x46de430` reads the host),
and `tx_index`, which the end step clears (`0x548b039`).

## Observed

The bundles run in order. For each one (`0x58679a0`; the copy `0x5868030` has the same code for
a state `0xb70` further on):

1. The gate, on the broadcaster (bundle `+0x20`). It writes nothing. It lets in
   - every bundle of an address in `c_staking.broadcasters` (`+0x2f0`), also an empty one;
   - from another address only if it is an active signer (`0x3c3b2b0`), and then only a bundle
     of `voteL1Hash`, `voteAbciDigest` and the `voteJail` of `CSignerAction`, not an empty one;
   - from such a signer in the jail (`jailed_signers.current`, `+0x180`) only `voteL1Hash`, all
     for the height of the state, while the byte at Exchange `+0x3e28` is 0.
2. After the gate, the nonce of the bundle (`+0x18`) at `0x560dca0`. The set of nonces is that
   of the broadcaster in `address_to_nonce_set`, the same that its own actions use. `ctr.tn`
   counts the attempt first. A new broadcaster gets a set even if the nonce is refused. Only an
   admitted nonce enters the set and counts in `ctr.vn`.
3. If either refuses, each action gives `0xc6`. It takes the place of an error from the checks
   before, such as `0x5b`. No action is admitted: no nonce, no weight, no row of `ust`, no
   counter but `tx_index`. The block goes on with the next bundle.
4. `0x548c8e0` puts the actions in four turns, each in the order of the bundle: `noop`; orders
   and modifies that are all post-only; `cancel` and `cancelByCloid`; the rest. The middle two
   look into a `multiSig`, the first does not. The replies go back to the order of the bundle.

The chain is no condition of these steps. The gate passes the chain byte (`+0xb9a`) only to the
search for an active signer.

So the refusal `0x36` of an account without a row in `ust` can only follow in a bundle of
votes: a broadcaster's bundle excepts its accounts from it.

### A new state

From the code: two places were found that allocate the state of `0x42c8` bytes, `0x3c1366b`
and `0x5a6c05d`. The first fills it from a decoded state (four callers: files and gossip), the
second copies another one. No place was found that makes a state without a decoded one. The
target's reader gives no state for `orders.rmp` without `broadcasters`. So #115 has no built-in
value for a fresh chain, and none is invented here.

## What hl-node does

- On a state file: steps 1 to 4, with the replies and files of `blocks.tsv` byte for byte.
  Before, it admitted the actions of any bundle, ignored the bundle's nonce, and ran the
  actions as they came. The signer case of step 1 is not there, because `check_started`
  refuses a block with any of those votes.
- Without a state file nobody knows the broadcasters. Every bundle is let in and its nonce is
  not looked at, as before. **#115 would refuse all bundles of such chains with `0xc6`** unless
  their keys were in the set; the tests and local clusters sign with generated keys. Step 4
  applies there too.
- A block in hl-node's own format has no bundles. It runs as before.

The ledger has no new field: the nonces of a broadcaster are in the sets that it stores already.

Two existing tests start from a state file and sign bundles with keys that the gate refuses.

`accounts_without_a_row_come_in_with_the_bundle_of_a_broadcaster` had expected `0x36`
for a bundle that is not from a broadcaster. That is the answer of the admission alone. With
the gate before it the answer is `0xc6`, as in the seventh row of `blocks.tsv`. Its bundles
now have the time of the block as nonce; 7 is too old.

`named_replay_compares_the_projected_root_after_the_last_requested_batch` ran a bundle of a
generated key with the nonce 101. Its state now has that key in `broadcasters`, and the nonce
is the time of the block. The compared root comes from the same bundle in a block, no longer
from the action alone, and `ctr.vn` grows by 2, for the bundle and the action.

## Checks

```sh
python3 -B research/work-items/RE-009-i3923-bundle-admission/verify.py   # about 2 minutes
cd src/hl-node
cargo test --offline --lib -- bundles state_orders
cargo test --offline --test verify_gossip
```

`verify.py` makes the tables again and compares them. Seven changes of one byte of the target
each change a table. [`offline.log`](offline.log) has the output, and seven single changes to
the Rust source with the tests that see them.

## Unknown, and not done

- The bundles are synthetic. No block of the real chain is here.
- What sets the byte at `+0x3e28`. Three callers of the state builder store 0 after the start.
- The signature checks of all actions come before the gate. A block with an action that hl-node
  cannot run is refused as a whole, also if #115 would refuse only its bundle.
- `VoteGlobalAction` can change `broadcasters` (`0x28ce3d6`). hl-node refuses it on a state file.
- Seen on the way, not changed: a `cancel` with a valid asset sets field `s` of the account's
  row in `ust` to `v` if it is not set (`0x5551827`). hl-node leaves it, so its file differs
  after the first cancel of an account whose row has no `s`. `steps.tsv` of the cancel packet
  has no such account.

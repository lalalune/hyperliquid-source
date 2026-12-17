# #3917 · Finished withdrawal index pruning

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This RE-010 ledger follow-up sits with the bridge retain evidence.
The logical `Bridge2State::prune` and generic `SmallMap::retain` already
filter by time and handle map shrinkage respectively. The separate
`state::FinishedWithdrawals` used by `WithdrawalHandoff::finish_rows` and
`FreshWithdrawalState` could only insert or replace. Its explicit physical
head and capacity affect subsequent writes. The new method handles the
withdrawal index alone.

## Observations on the capture

- At `0x44d7b59..0x44d7b61` the writer saves the owner and R9. At
  `0x44d7ec1..0x44d7ee2` it passes owner +0x1a0 and that payload to
  `0x3ce0ac0`. The prune caller saves RSI at `0x44d7964`, then passes the
  same field offset and the saved cutoff at `0x44d7ae7..0x44d7af9`.
- The flat path at `0x454fe50` addresses 48-byte rows through head + index
  modulo capacity. Both the prefix scan at `0x454fec3` and compaction scan
  at `0x454ff61` use signed greater for +32, then unsigned greater for
  +36 and +40. Equality falls out. The exchanges at `0x454ffa8..0x4550002`
  leave survivors in order. The only descriptor write is length at
  `0x455002e`, including when every row expires.
- The tree path at `0x3878018..0x3878061` compares the same three words at
  node +0x168 + 12 × index. On expiry it decrements length at `0x3878142`
  before the removal call at `0x387816a`. After iteration the tree tag
  and unsigned length <32 at `0x3cea6b2..0x3cea6c8` select conversion.
- The call at `0x3cea7db` connects this case to the existing
  [row collector](../../RE-001-node115-alt-l1map-rows/README.md). Its input
  +0x40 receives the surviving length at `0x3cea7c9`. At `0x3dd3123` it
  derives exactly 48 × length bytes, uses zero capacity when empty and
  saves capacity at `0x3dd3176`. The loop at `0x3dd3230..0x3dd328f`
  joins each 32-byte key area to its 12-byte value in order. The caller
  installs head zero at `0x3cea7ea` and publishes at `0x3cea8b6`.

The Rust model uses the existing `BridgeTime` ordering. Valid initialized
timestamps have a nonzero first word, used as the iterator niche at
`0x3cea6ab` and `0x3dd325b`. Malformed trees containing a zero first word
are outside this result. No new validation or calendar conversions are
imposed. Inactive slots, padding, allocator behavior, the pruning schedule
and full bridge behavior remain outside the model.

## Static and offline replay

Run from the repository root with the local artifact and Rust 1.95.0.

```sh
p=research/work-items/RE-011-node115-bridge-identity-batch-24/finished-withdrawal-prune
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py"
cargo +1.95.0 test --locked --offline --manifest-path src/bridge/Cargo.toml --test finished_flat
cargo +1.95.0 test --locked --offline --manifest-path src/bridge/Cargo.toml --test small_map -- retain_filters_flat_and_tree_and_flattens_small_tree --exact
```

The [log](offline.log) includes the added tests against original state.rs
at `9289ca77bb1adba6e22ef7c0f17c310882fd6f06`, each one-at-a-time mutation
and the restored source. Cases cover all 64 masks at each of six heads,
0 through 65 tree survivors, post-drain and post-conversion insertion,
and signedness boundaries in both forms. Each signedness control flips
bit 31 on both operands of just that comparison. Other mutations retain
equality, demote at 32, floor capacity at four, reset the drained head,
or write survivors at their old indices.

The replay checks six existing compiler records in batches 16 and 24 and
the row collector packet against full FDE extents, raw hashes, existing
four-byte relocation operands and omission controls. No new masks or
byte credits are introduced. The new Rust method is a state reconstruction
with no claim of a new compiler match, native execution or gate completion.

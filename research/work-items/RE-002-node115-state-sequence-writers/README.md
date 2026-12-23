# RE-002 #3929 · Sequence and record writers of the saved state

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. No gate change.

**Question.** `rmp_serde::Serializer::collect_seq` was the largest group of uncompared bodies: up to 4,248 bytes each, present in three
copies of the state (`0x21f…`-`0x22f…`, `0x412…`-`0x41c…`, `0x527…`-`0x530…`). Earlier harnesses with the same types did not reach them. What
is different in the node's build?

78 functions, 110,278 bytes, are rebuilt here from Rust source. All are complete FDEs and equal in every byte outside relocation fields
(104,060 bytes raw-equal). The last column gives start, bytes and the build (mode and codegen units) that gives the body.

| Component | Writes | Functions |
| --- | --- | --- |
| abci | SpotClearinghouse user_states, sequence of (user, spot UserState) | `0x2221430` 2,240 (exchange 6), `0x417a2c0` 2,240 (exchange 6), `0x528bf30` 2,300 (exchange 10) |
| abci | map of quote tokens to the time of enabling, sequence of (token, time) | `0x412fcb0` 1,445 (exchange 3) |
| abci | map of tokens to USDC prices, sequence of (token, price) | `0x4182530` 2,042 (exchange 3), `0x52b2d80` 2,253 (exchange 10) |
| abci | map of users to ordered sets, sequence of (user, set) | `0x221a5c0` 1,445 (exchange 6), `0x41338d0` 2,839 (exchange 3) |
| abci | map quote token to status, sequence of (token, enabled or disabled) | `0x2200060` 2,093 (exchange 6), `0x4153a80` 2,093 (exchange 3) |
| abci | spot UserState, pretty JSON | `0x3bff710` 1,163 (state 16), `0x4d78240` 1,163 (state 16) |
| abci | validator votes on L1 actions, sequence of (action, tracker) | `0x2263480` 1,384 (exchange 6), `0x417ed50` 1,384 (exchange 3), `0x528a930` 1,687 (exchange 10) |
| abci | withdrawal queue, sequence of (time, [Withdrawal]) | `0x52c7300` 4,003 (state 6) |
| assets | Aqav2DayHistory record | `0x2929b30` 447 (exchange 5), `0x5a2b830` 447 (exchange 5) |
| assets | Aqav2DayHistory record, buffered | `0x2929cf0` 838 (exchange 16), `0x3c47290` 838 (exchange 16), `0x5a2b9f0` 838 (exchange 16) |
| bridge | (time, event id) element of a sequence of unknown length | `0x5305ca0` 1,470 (state 6), `0x53067a0` 1,470 (state 6) |
| bridge | finished withdrawals, sequence of (user and nonce, time) | `0x413b390` 1,445 (exchange 3) |
| bridge | votes, sequence of ((), value state) | `0x529b7a0` 1,556 (exchange 10) |
| exchange | AgentTracker pending removals, sequence of (account, {(agent, time)}) | `0x52a7fc0` 4,248 (agents 10) |
| fees | fee fractions, sequence of (user, f64) | `0x224f760` 1,646 (exchange 6), `0x52c45b0` 1,900 (state 6) |
| fees | map of referrers, sequence of (user, ReferrerState) | `0x220f5b0` 2,271 (state 16), `0x5279c20` 2,523 (state 6) |
| l1-shared | map sequence without a direct caller | `0x222f090` 732 (records 10), `0x52c1050` 732 (records 10) |
| l1-shared | votes, sequence of ((), key state) | `0x5298980` 1,572 (exchange 10) |
| l1-shared | votes, sequence of ((), value state) | `0x5291bd0` 1,556 (exchange 10) |
| l1-shared | votes, sequence of (global action, value state) | `0x529bdc0` 1,624 (records 10) |
| l1-shared | votes, sequence of (hash, value state) | `0x529a5d0` 1,631 (records 10), `0x52e3ef0` 1,631 (records 10) |
| l1-shared | votes, sequence of (no voter, ()) | `0x5290fd0` 621 (counters 16) |
| l1-shared | votes, sequence of (no voter, signature) | `0x52ccbf0` 654 (counters 16) |
| l1-shared | votes, sequence of (no voter, time) | `0x527b340` 654 (counters 16) |
| l1-shared | votes, sequence of (user and amount, value state) | `0x527f770` 1,405 (counters 16) |
| orderbook | (user, book UserState) pair, buffered | `0x228cbf0` 636 (state 3), `0x2291490` 636 (state 3), `0x41bb690` 636 (state 3), `0x41c4010` 636 (state 3) |
| orderbook | TWAP heap key, pretty JSON | `0x38cac80` 895 (exchange 8) |
| orderbook | book UserState through the byte-sequence probe | `0x5916630` 465 (exchange 6), `0x5917180` 465 (exchange 6) |
| orderbook | book user states, sequence of (user, book UserState) | `0x529c7b0` 1,807 (state 6), `0x52c0370` 1,807 (state 6) |
| orderbook | client order ids, buffered sequence of (oid, cloid) | `0x2263180` 761 (exchange 3), `0x4186a30` 761 (exchange 3), `0x52dea10` 761 (exchange 3) |
| orderbook | client order ids, sequence of (cloid, oid) | `0x52ba3e0` 1,149 (records 10) |
| orderbook | client order ids, sequence of (oid, cloid) | `0x52d36a0` 1,149 (records 10) |
| orderbook | client order ids, sequence of (user, tracker) | `0x52d8470` 1,402 (state 6) |
| orderbook | map entry with a list of order ids, pretty JSON | `0x4641d80` 943 (exchange 5), `0x4642c50` 943 (exchange 5) |
| orderbook | open order tracker, sequence of (perp, PerpData) | `0x22229b0` 1,254 (exchange 6), `0x413e2a0` 1,254 (exchange 6), `0x52dac60` 1,407 (state 6) |
| orderbook | price levels, sequence of (price, Level) | `0x22194c0` 1,658 (state 16), `0x2235eb0` 1,658 (state 16), `0x5274c90` 1,831 (state 6), `0x52b9960` 1,831 (state 6) |
| risk | OraclePx record | `0x2d17de0` 432 (state 6), `0x38b8470` 432 (state 6), `0x517f270` 432 (state 6) |
| risk | OraclePx record, buffered | `0x2d17810` 683 (state 6), `0x38b81c0` 683 (state 6) |
| risk | outcome Template record | `0x4490310` 1,147 (state 10), `0x547be00` 1,147 (exchange 10) |
| risk | outcome Template, pretty JSON | `0x4490790` 451 (exchange 16), `0x547c280` 451 (exchange 16) |
| staking | EpochTracker, sequence of (number, {account}) | `0x5293d60` 3,186 (agents 10) |
| staking | set of node addresses, sequence | `0x5278fd0` 688 (state 6) |
| vaults | SubAccountTracker, sequence of (user, [SubAccount]) | `0x2248b10` 3,639 (state 16), `0x413fd30` 3,639 (agents 12) |

## What gives the match

1. `UnknownLengthCompound::from` of rmp-serde 1.3.0 must be inline in `collect_seq`. `build.sh` adds `#[inline(always)]` on the function's own line,
   as RE-001-node115-agent-rmp-sequences does. Control: `PLAIN_RMP_SERDE=1` (published crate) with the same build `exchange 6` gives 17 of the
   33 open functions. The 16 that are lost are all sequence writers.
2. Each type is saved by **one** route: `fu::write_value`, which picks `rmp_serde::to_vec_named` or `serde_json::to_vec_pretty`. The older
   harness instantiates seven writers for each record. That changes the number of callers, the inlining and the drop code of the buffer.
3. A `Vec` with elements of another size grows in the same crate (`grow8`, `grow32`). Without one the layout arguments of `RawVecInner::do_reserve_and_handle`
   are propagated into the callee.
4. The three copies differ in one load of the map iterator: `cmp dword [rdx], 2` in the copy `0x412…`, `cmp qword` in the others. The load is narrow
   when `L1Map`'s `size_hint` and `VecDeque`'s `Iter::len` are in one codegen unit. 3 units give the copy `0x412…`, 6 units the copy `0x21f…`,
   and 10 units (or 6 without the exchange record) the copy `0x527…`. The node's own unit counts are not known: these numbers only sort the same source into equal groups.

`exchange` adds the records of `harness/l/src/spot.rs` (spot clearinghouse, delayed actions, hyperliquidity, vote trackers) under one root, as fields of the
exchange. The field names are those of the registered record writers and of the decoders in RE-008-alt-state-type-decoders.

## Assumptions and gaps

- Type and function names of the harness are ours. `Action` is a 240-byte stand-in; no function here depends on its writer.
- Of 1,742 references, 1,241 name the same thing in the node, 299 the same function in another copy or line, 200 are open (GOT slots, the
  unwinder, callees that are not registered or differ in size) and 2 differ: `0x5916630` and `0x5917180` call the drop of a `BTreeMap` that is
  registered under another type. Every key string that is compared is equal.
- `0x222f090` and `0x52c1050` have no direct caller. Their element types are not settled.
- Exception tables are not compared.
- `0x5aef7f0` (657 bytes) has equal bytes in `exchange 3`, but its three keys are other letters than those of our `UserBalance`. It is another
  record and is not registered.
- Further matches of these builds at addresses held by other tasks are not registered.

## Replay

```sh
p=research/work-items/RE-002-node115-state-sequence-writers
python3 $p/census.py                 # rechecks the stored records and reference addresses
for x in "state 3" "state 6" "state 10" "state 16" "exchange 3" "exchange 5" "exchange 6" "exchange 8" "exchange 10" "exchange 16" \
         "agents 10" "agents 12" "records 10" "counters 16"; do
    set -- $x; bash $p/build.sh work/w-$1-$2 $1 $2 && python3 $p/census.py --scan work/w-$1-$2 $1 $2
done
python3 $p/census.py --select 'work/w-*.pkl'
```

Dependencies are the vendored crates under `src/` and the locked registry crates (`cargo fetch --locked` in the harness of
RE-001-node115-agent-rmp-sequences). Nothing that is compiled here is run. Next: the open sequence writers of this family whose element types are
not in the harness yet (exchange misc `0x2269110`, mempool `0x225beb0`, IP overrides `0x2244970`, TWAP `0x21fb580`).

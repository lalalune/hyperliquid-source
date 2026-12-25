# Skeptic review of foundation-owners/verdicts.tsv

Result: 84 decided rulings checked, 3 refuted, 81 stand. The table is usable after the three corrections below.
Nothing was built, landed or moved.

## How it was checked

Own reader, written for this review; none of the table's scripts or caches were used. It reads artifacts/node/115/hl-node as data:
`.eh_frame_hdr` for function bounds, `.rela.dyn` for GOT slots, vtables and panic Locations, and a byte scan of `.text` for direct
calls, jumps, GOT calls and rip-relative loads. Registered neighbours and labels came from the byte-window shards.

- All 96 rows, mechanically: sizes, caller lists and first-party Locations agree with the binary (one caller list is shortened to "and 1 more").
- All 84 decided rows, one by one: callers, callees, strings, vtables with their `expecting` functions, and four or more neighbours on the
  larger ones. 41 of them move a function out of foundation, 43 keep it. Key bodies were disassembled in part.
- Of the 12 undecided rows, 10 were read the same way (not 0x50fd0e0 and 0x50fde50). They name no owner, so they are not in the count.

A neighbour's registered owner was not taken as proof by itself, because many registrations are themselves guesses by caller.

## Refuted

| address | size | ruling | why |
| --- | ---: | --- | --- |
| 0x36740c0 | 1,453 | foundation (weak) | The stated fact is wrong and the rest is circular. The split time is not now + 10 s: 0x3674105..0x367416d reads the period at state+0x30 and computes period / 1000 * 1.1. The 10 s constant belongs to the neighbour 0x3673b80 (see RE-001-node115-p06-vote-split). That neighbour is registered foundation from a callers lead. The only caller, 0x422c960, is a generic bucket guard with an application closure inlined, so it says nothing about what the closure calls. The body reads a rate-vote state (map at +0x10, period at +0x30); the previous function is registered exchange and the next is fees. Correct value: undecided, probably an l1 component. |
| 0x369f950 | 1,470 | exchange (strong) | Leaving foundation is right, exchange is not shown. No Location. The evidence is the registered owner of the reserve methods beside it, and type-owners.tsv marks `Reserve` as `split`, which its README calls a guess. Those methods are called by the functions that cite l1/src/bole/user_state.rs:239 (0x2bb52a0, 0x2bb7270, 0x2bb98a0 and others). open.tsv files those as l1-shared, proved, and components.json gives exchange only l1/exchange/*. |
| 0x36a1330 | 2,283 | exchange (strong) | Same gap: it is the only caller of 0x369f950 and follows the same reserve methods; its only first-party Locations are the travelling entry.rs:60 and 64. |

For the last two, one decision is needed: does the reserve (bole) code belong to exchange or to l1-shared? If the coordinator keeps the
registry's habit (reserve methods are exchange), both rulings hold by convention. They are not shown by the binary.

## Rulings that stand although a stated reason is wrong

- 0x3c3d480 (8,082, staking): not "end-of-epoch work". Its three callers are the validator action handlers (impl_user.rs:195). It validates a
  profile, registers, retires a signer and jails. It sits between owner_of and lock_account, after c_staking/jailing.rs:38.
- 0x2cf8f20 (3,328) and its copy 0x4d52b60 (3,195) (foundation): the key is not an address. In 0x2cf8f20 it is a `bytes::Bytes` plus a u64, in 0x58-byte
  rows whose value is a tagged 0x30-byte enum. It is still `L1Map::extend`: it consumes a map iterator and inserts each row.

## Independent support for the largest or least certain rulings

Generic functions are placed by legacy symbol, and trait impls start with the length of their header. The computed lengths fit the positions:

- 0x4fea6a0: `GenericShunt` and `Flatten` as Iterator are both 106 characters, as is the serde_json SerializeStructVariant header after it.
  G < f < serde_json puts this function exactly at `Flatten::next`: rust-core.
- 0x2cf8f20: with module path base::l1_map::l1_map, Extend is 117 and FromIterator 123. AssertUnwindSafe::call_once is 115. The run is
  thread call, the two extends, others, then the from_iter windows. This is an inference from order, not a symbol read from the file.
- 0x4e41510 (14,054) and 0x4e40990 (2,932): between rolling writers and base u.rs zip_equal; `13quorum_policy` sorts there, before `1u`.
  "weak" is too cautious. By the same logic the registered consensus windows 0x4e406f0 and 0x4e44c00 are base code. The larger one also compares vote actions.
- 0x4039710, 0x40bcb50: the vtable each one loads leads to `expecting` for struct BackstopLiquidator (0x36cd350) and struct UserState (0x3c4d170).
  0x40bcb50 also calls the PositionMap reader, which separates it from the other UserState in l1/src/bole. 0x1e6eae0 loads "struct UserStates with 6 elements" itself.
- 0x14e5330: calls tokio_metrics RawMetrics::metrics through GOT slot 0x64e0610 and swaps +0x68, as stated.
- 0x4fb98f0, 0x4fba2f0: the only two functions that load node/src/stream_msg.rs; the plain lock scopes load only base/src/lock_id.rs.
- 0x5a7c7d0, 0x5a7e360: inside a run in source order of consensus/server.rs (lines 142, 459, 167, 193, 318, 472). 0x5a62220 is between gossip_rpc.rs and connections.rs.
- 0x5a72580: the only function in the file that cites ema_tracker.rs:41; heartbeat_tracker.rs before it, RoundLatency after it.
- 0x23fea20: all four callers are order-book functions on both the perpetual and the spot side; 0x23fcb20, four functions earlier, is the matching insertion.
- 0x3bf6950, 0x3c42880, 0x2e08b90, 0x595ec00, 0x3691520, 0x2d35a80, 0x2d36860, 0x2cfa800: neighbours, callees and callers agree with the ruling.

## Systematic points

1. The address-order rule treats a registered owner as evidence. Where that owner came from a caller or from an unsettled type, the ruling is
   circular. This is the cause of all three refutations. No other decided row was found to depend on it alone.
2. "proof" is too strong for the base-block rows without a first-party Location (0x1573090, 0x1596860, 0x1564b30, 0x1545390, 0x1549950, 0x156f110).
   The block claim itself holds: 83 functions there cite base files, 65 the hyper forks, none another first-party crate. But dozens of
   functions in the block are registered node-runtime, abci, bridge or storage, among them the `expecting` function of SignedIndexedUpload
   (0x1585010). Either those are misfiled or the rule has exceptions. Read these six as strong.
3. The five profiled-lock rows stay undecided and lean to transport. The README of RE-001-node115-function-owners says lock generics are
   foundation. The table does not mention that rule; it should be applied or rejected openly.
4. 0x158cdc0 (9,378) leaves first-party code by symbol (tokio block_on), which matches the registered tokio polls. Most of its bytes are still
   slack_alert.rs code. Whoever matches it needs that source, and the move must not be read as less work.

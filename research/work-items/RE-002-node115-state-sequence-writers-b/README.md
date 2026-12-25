# RE-002 #3929 · More sequence and record writers of the saved state

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. No gate change.

**Question.** RE-002-node115-state-sequence-writers rebuilt 78 of these writers and left about 290 open. Which facts about the types are wrong
or missing in its harness?

24 functions, 38,759 bytes, are rebuilt here from Rust source. All are complete FDEs and equal in every byte outside relocation fields
(36,551 bytes raw-equal). The last column gives start, bytes and the build (mode and codegen units) that gives the body.

| Component | Writes | Functions |
| --- | --- | --- |
| abci | deployers by token name, sequence of (name, user) | `0x41646f0` 1,733 (trade 3), `0x52971d0` 2,180 (trade 4) |
| abci | map of users to ordered sets of abstraction kinds, sequence of (user, set) | `0x52bab90` 3,792 (trade 4) |
| abci | map of users to ordered token sets, sequence of (user, set) | `0x223b660` 2,839 (trade 6), `0x5289200` 3,121 (trade 4) |
| abci | tokens by id, sequence of (id, token) | `0x2221cf0` 1,887 (trade 6), `0x52a4860` 2,182 (trade 4) |
| action-wire | map of texts, sequence of (text, text) | `0x417c370` 1,124 (trade 3) |
| l1-shared | votes on global actions, sequence of ((), key state) | `0x224c890` 2,104 (trade 6), `0x4174db0` 2,104 (trade 3) |
| orderbook | order slab, sequence of vacant and occupied entries | `0x5298230` 1,040 (trade 4), `0x52e5a50` 1,040 (trade 4) |
| orderbook | trailing stop order record | `0x2d387e0` 606 (all 5), `0x2d38a40` 606 (all 5), `0x38cbbe0` 606 (all 5), `0x38cbe40` 606 (all 5), `0x5a1fb40` 606 (all 5), `0x5a20100` 606 (all 5) |
| orderbook | trigger orders by order id, copied from a map into a vector | `0x23502e0` 1,195 (trade 9), `0x23537f0` 1,195 (trade 9) |
| risk | outcome Template record | `0x25d7dc0` 1,275 (all 5) |
| risk | outcome Template record, buffered | `0x25d82c0` 2,120 (all 5), `0x448fae0` 2,096 (trade 3), `0x547c450` 2,096 (trade 3) |

## What the bytes say

`harness.patch` is the whole change to the first packet's harness. Each point was read from a difference between the node and a near miss.

1. The hexadecimal text writers are in another crate: the node calls them through a GOT slot (`call [rip]`). They moved from `l/src/hex.rs` to a crate of
   their own. This gives `0x2221cf0` and `0x52a4860`, which were one byte too short.
2. `OrderCore` has an optional size. The two loads at `+0` and `+8` in `0x25dd010` are the presence word and the value of `S`; every later
   field of a trigger order, trailing stop order or book entry is 8 bytes further. With it the six trailing stop writers match.
3. The variants of a slab entry are written `v` and `o` (`0x5298230`, `0x52e5a50`).
4. A scheduled cancel is `{t: optional time, n: count}` and both fields are left out when empty. Its four writers `0x2415800` to
   `0x3c296c0` also match here; they were registered from another harness in the meantime, as were `0x223dbe0`, `0x2244970` and `0x3d37290`.
5. The deployer map has the token name newtype as key, the IP override map the node address newtype, and one vote tracker votes on global actions.
6. The level queue is tested with a separate function (`0x452a880`: length at `+0x18` is 0), not with a comparison against an empty value.
   No function here depends on it yet.

Mode `trade` saves only the order book, spot, exchange and tracker records. With fewer records the compiler cuts the crate into other units; 3, 4 and
6 units then give the copies `0x412…`, `0x527…` and `0x21f…` of the node. The node's own unit counts are not known.

## Controls

- The first packet's harness, unpatched, in the same build `trade 6` (`NO_PATCH=1`) gives one of these functions, `0x223b660`.
- One changed literal byte in each stored body: none is accepted.

Both are in `offline.log`, with every match of the five builds.

## Assumptions and gaps

- Type and function names of the harness are ours. `Again<T>` in `body.rs` stores a value type a second time, so that its writer has two callers, as
  the callees registered in the node have. Which other record of the node does this is not known.
- Of 608 references, 399 name the same thing in the node, 167 the same function in another copy or line, 42 are open (GOT slots, the
  unwinder, callees that are not registered or differ in size) and none differs.
- `0x417c370` writes text pairs for two callers of the action writer; which action's map it is, is not settled.
- Exception tables are not compared.
- Further matches of these builds at addresses held by other tasks are not registered.
- Still open, with the remaining difference: `0x2203b00`, `0x41567f0`, `0x529d140` (the key is loaded late in the node), `0x2229530`, `0x418b000`,
  `0x52cf100` (the writer of an `UnvalidatedCollection` set must stay out of line), `0x527fcf0` (user data entry of 0x70 bytes),
  `0x5297a60` (pair writer must be inline), `0x2402ed0` and its copies (price field writer must be inline).

## Replay

```sh
p=research/work-items/RE-002-node115-state-sequence-writers-b
python3 $p/census.py                 # rechecks the stored records and reference addresses
for x in "trade 3" "trade 4" "trade 6" "trade 9" "all 5"; do
    set -- $x; bash $p/build.sh work/w-$1-$2 $1 $2 && python3 $p/census.py --scan work/w-$1-$2 $1 $2
done
python3 $p/census.py --select 'work/w-*.pkl'
```

Dependencies are those of the first packet. Nothing that is compiled here is run.

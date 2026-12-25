# RE-002 #3929 #3919 #3926 · Neighbours of registered functions with another row, field or state layout

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. No gate change.

**Question.** Many functions that are still open differ from a registered function in a few operands only: a field offset, the size of a row, the
name of a field. Does the committed source of the neighbour give the open function when that one parameter is changed?

11 functions, 10,053 bytes, are rebuilt here from Rust source. All are complete FDEs and equal in every byte outside relocation fields
(9,483 bytes raw-equal). The last column gives start, bytes and the build (case and codegen units of `build.sh`) that gives the body.

| Component | What it does | Functions |
| --- | --- | --- |
| consensus | vote payload of (u, n), MessagePack | `0x5afd4b0` 507 (records 16) |
| consensus | vote payload of (user, usd), MessagePack | `0x5afcf60` 533 (records 16) |
| consensus | vote payload of (user, wei), MessagePack | `0x2771210` 521 (records 16) |
| consensus | vote payload of (validator, last_epoch_round), MessagePack | `0x5612bc0` 533 (records 16) |
| foundation | Vec::from_iter of VecDeque::IntoIter, rows of 304 bytes (a vote action and its value state) | `0x237f8f0` 987 (deque 3) |
| orderbook | map entry with a pair map of 72-byte buckets, pretty JSON | `0x4667d20` 1,706 (rows 4) |
| orderbook | open order data of one perp, buffered | `0x517d1f0` 1,122 (state 3) |
| orderbook | per-clearinghouse order admission check | `0x2753840` 554 (hip3 16), `0x5aed270` 554 (hip3 16) |
| orderbook | perp TWAP order validation, compact state layout | `0x22e56a0` 1,518 (twap 16), `0x57c9f60` 1,518 (twap 16) |

## What the bytes say

1. **TWAP order validation**, `0x22e56a0` and `0x57c9f60`. The registered body `0x57caf30` reads the state of the extended layout. These two read the same
   fields 0xb70 lower: dex list `+0x7c8` (was `+0x1338`), switches `+0x39fc` and `+0x39fd`, list at `+0x3ac8`, counter map `+0x3ce8`. The flags at `+0x7b8`
   and `+0x7b9`, in front of the extra block, do not move. `twap.patch` moves the extra block of the stand-in state in front of the dex list and calls the
   second instance of the function.
2. **Order admission check**, `0x2753840` and `0x5aed270`. Against `0x5aed4a0` one operand differs: the mode byte is at `+0xb99`, not `+0x1709`; the difference
   is 0xb70 again. The harness of the registered packet has this layout as its second instance; only the first was registered.
3. **Ring to vector**, `0x237f8f0`. The rows are 304 bytes (`0x130`) where the registered `0x23762f0` has 208. The ring drop it calls, `0x24fd190`, is registered
   as that of pairs of a vote action and its value state.
4. **Vote payload records**, `0x5afcf60`, `0x2771210`, `0x5612bc0` and `0x5afd4b0`. Two fields, a 20-byte `Address` and a number, with these names:
   (`user`, `usd`), (`user`, `wei`), (`validator`, `last_epoch_round`), (`u`, `n`). In the last three the number is loaded after the address is written. A plain
   `u64` field is loaded before that; a derived newtype over `u64` gives the node's order. `usd` is a plain number.
5. **Pretty JSON map entry**, `0x4667d20`, called from the writer of the open order data of a user (`0x44851c0`). Its hash map has 72-byte buckets with the key
   at `+0x40`, after the value. The registered neighbour `0x4655130` has 48-byte buckets with the key at `+0x28`.
6. **Open order data of one perp, buffered**, `0x517d1f0`. This is the third copy of `0x2d16080` and `0x4484a00`, from the same source and build.

## Controls

- `NO_PATCH=1` builds the neighbour without the change: none of the open functions is matched by `twap`, `deque`, `records` or `rows`. `hip3` and `state` have no change.
- One changed literal byte in each stored body: none is accepted.

Both are in `offline.log`, with every match of the six builds.

## References

Of 156 references, 77 name the same thing in the node, 23 the same function in another copy or line, 45 are open (GOT slots, the
unwinder, placeholders and callees that are not registered or differ in size). The rest are marked `!` in `census.json`. They were read by hand:

- `0x22e56a0` and `0x57c9f60`: four panic locations. The stand-in source has other line numbers than the node's files.
- `0x237f8f0`: the drop of the ring and of a row. In the harness a row is an opaque block of 38 words with an out-of-line drop.
- `0x517d1f0`: one call goes to the signed integer writer `0x4e38270` (1,115 bytes), which is registered under the same name from another crate build.
- The callees of `0x57c9f60` stand at the places where `0x57caf30` calls their extended-layout versions (`0x55e8c30` and `0x55e8cb0`, `0x55ff9e0` and `0x55ff970`,
  `0x5aed270` and `0x5aed4a0`).

## Assumptions and gaps

- The names of types and functions in the harnesses are ours; field names of the records are string data of the node.
- The callees of the TWAP check are placeholders, as in its registered packet. This packet says nothing about their bodies.
- Exception tables are not compared.
- `0x250bad0` (1,530) and `0x2507300` (1,663) stay open: their neighbours `0x459d2a0` and `0x459e390` pass the token writer an address, they pass the number.
- `0x413c740` (1,429): the sibling writer has a 64-bit test of the map tag where the node has a 32-bit one, and an inlined element writer.

## Replay

```sh
p=research/work-items/RE-002-node115-neighbour-layout-variants
python3 $p/census.py                 # rechecks the stored records and reference addresses
for x in "twap 16" "hip3 16" "deque 3" "records 16" "rows 4" "state 3"; do
    set -- $x; bash $p/build.sh work/n/$1-$2 $1 $2 && python3 $p/census.py --scan work/n/$1-$2 $1 $2
done
python3 $p/census.py --select 'work/n/*.pkl'
```

The harnesses are those of the packets named in `build.sh`; `records.rs` is `payload.rs` of the vote payment packet with four records, newtypes for the numbers
and one out-of-line writer of the address. Nothing that is compiled here is run.

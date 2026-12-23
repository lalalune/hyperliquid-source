# RE-002 #3929 · Order and price level records of the saved book

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. No gate change.

**Question.** The packets RE-002-node115-state-sequence-writers and -b rebuilt the sequence writers of the book. The record writers they call for
trigger orders, trailing stop orders, open order data and price levels were still open. What are their types?

23 functions, 23,418 bytes, are rebuilt here from Rust source. All are complete FDEs and equal in every byte outside relocation fields
(21,540 bytes raw-equal). The last column gives start, bytes and the build (mode and codegen units) that gives the body.

| Component | Writes | Functions |
| --- | --- | --- |
| orderbook | open order data of one perp | `0x2d164f0` 592 (all 3), `0x44847b0` 592 (all 3), `0x517d660` 592 (all 3) |
| orderbook | open order data of one perp, buffered | `0x2d16080` 1,122 (all 3), `0x4484a00` 1,122 (all 3) |
| orderbook | price level record | `0x4495780` 1,263 (all 10) |
| orderbook | price level record, buffered | `0x4495000` 1,919 (all 10) |
| orderbook | trailing stop order record, buffered | `0x2d38310` 1,231 (all 10), `0x2d38fb0` 1,231 (all 10), `0x38cc0a0` 1,231 (all 10), `0x38cc570` 1,231 (all 10), `0x5a1f670` 1,231 (all 10), `0x5a20360` 1,231 (all 10) |
| orderbook | trigger order record | `0x2402ed0` 836 (all 10), `0x2403980` 836 (all 10), `0x449d0b0` 836 (trade 8), `0x5a240f0` 836 (trade 8), `0x5a247f0` 836 (trade 8) |
| orderbook | trigger order record, buffered | `0x2403220` 930 (all 10), `0x24035d0` 930 (all 10), `0x449cd00` 930 (all 10), `0x5a23a50` 930 (all 10), `0x5a24440` 930 (all 10) |

## What the bytes say

`harness.patch` is the whole change to the harness of packet -b.

1. Open order data of a perp is `{n, s, P, p, l}`. The two pairs `n` (`+0x08`) and `s` (`+0x18`) and the position `P` (`+0x28`) are left out when
   they are zero; `p` and `l` are always written. The harness always wrote `n` and `s`.
2. A price level leaves out its queue `q` (`+0x30`) when a separate function says it is empty: `0x452a880` tests the length at `+0x18` of its argument. It is
   called with the address of the queue. In the harness the function is also stored by address (`QUEUE_TEST`); without that the compiler
   passes the length instead of the address.
3. `OrderCore` is written from a second place as well. Then its writer stays a function of its own, and the field `c` is written inline in the
   trigger order and trailing stop order, as in the node. In the harness that place is a map (`Again<OrderCore>`); which record it is in the node is not known.

## Controls

- Packet -b's harness without this patch, same build `all 10` (`NO_PATCH=1`): five of the 23 functions, the plain trigger order writers
  `0x2402ed0`, `0x2403980`, `0x449d0b0`, `0x5a240f0` and `0x5a247f0`. They do not depend on the three points above.
- One changed literal byte in each stored body: none is accepted.

Both are in `offline.log`, with every match of the three builds.

## Assumptions and gaps

- Type and function names of the harness are ours. The codegen unit counts sort the source into equal groups; the node's own counts are not known.
- Of 495 references, 378 name the same thing in the node, 97 the same function in another copy or line, 20 are open (GOT slots, the
  unwinder, callees that are not registered or differ in size) and none differs.
- Exception tables are not compared.
- `0x58473f0` and `0x584c4c0` (1,213 bytes each) are clones of the queue of (order id, untriggered order). They matched only in a build in which the trigger
  price is a type of its own. No other body needs that type, so they are not registered.
- Still open: the order core writers `0x25dd010` and `0x25dca10`, the book order writer `0x4499aa0`, and the user state sequences `0x2207b60`, `0x2254550`,
  `0x414cdb0`, `0x4192d80`, where the node has the byte-sequence probe of the value inline.

## Replay

```sh
p=research/work-items/RE-002-node115-state-sequence-writers-c
python3 $p/census.py                 # rechecks the stored records and reference addresses
for x in "all 3" "all 10" "trade 8"; do
    set -- $x; bash $p/build.sh work/w-$1-$2 $1 $2 && python3 $p/census.py --scan work/w-$1-$2 $1 $2
done
python3 $p/census.py --select 'work/w-*.pkl'
```

Dependencies are those of the first packet. Nothing that is compiled here is run.

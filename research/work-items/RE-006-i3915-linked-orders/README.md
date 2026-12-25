# RE-006 · Linked perpetual orders through whole calls

- Component ID: `orderbook` (issue 3915). Task RE-006.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference: `origin/main @ 6051985e7b`. No reference source.
- Claim status: **observation** for the lines of `vectors.tsv` (printed by the interpreted
  target) and the bytes named below. **Inference** for names.
- Scope: `0x58fc770` (placement), `0x555d440` (`modify`), `0x58e0280` (cancel) and `0x58f1c20`
  (activation) with all callees, on perpetual orders that have a parent, a peer or children, with
  and without builders, and the `+0xb70` copies of the same calls. The target's own `0x58e48e0`
  and `0x58edb20` write the links. Not run: spot, the order batch that decides which orders to
  link, liquidation, trailing orders with links, and links that form a cycle.

## Result

`activate_perp_stored` refused every linked order, and the records of the other calls left linked
orders out. What the target does:

1. **An activated order stays in its owner's stored orders while the engine runs.** The map entry
   goes at the end (`0x58f3b7c`). If the order trades with its own parent, the cancellation of the
   parent takes the activated order along (code 9), and the call still goes on
   (`parent_own_maker_rests`, `parent_partial_child`).
2. **The open-order cap does not apply to an activated order.** The capacity check `0x5495210`
   passes any count when byte `+0xb8` of its argument is set (`0x54952b8`). At 9,000 open orders
   the activated order rests (`cap_9000`), and a placement at 1,000 is refused with status 36.
   Rust took the order off the count first and then applied the cap, so it refused from 1,001 on.
   This holds without links too.
3. **What happens to the peer depends on how the activated order ends.** It is cancelled with code
   11 when the order fills completely, and also when the margin for the rest is refused
   (`peer_reserve`). After any other refusal or a partial fill that closes, the peer stays and
   only its link goes (`0x58e6960`). If the order rests, both links stay.
4. **IDs of consumed orders stay behind.** The parent's child list and the children's parent link
   keep the ID of an activated order that is gone.
5. **A closing record describes the children that the order still has.** The lookup takes the
   owner's stored orders first, then the slab by order ID alone, so an order of another user is
   described too (`other_user`). A cancelled parent has none, because its children go first. The
   rejection of an activated order repeats its first record, with the children of that moment.
6. **A stored order without a position left to reduce takes its resting children along**, all
   with code 10.

With these changes the Rust `exchange` crate prints the same lines for all 2,530 operations:
149 sequences (60 random, seed `0x1147ed`), 1,334 placements, 122 modifications, 89 cancels, 187
activations (40 refused), 183 fills, 54 records with children. The `+0xb70` copies print the same
lines for all 149.

In Rust the resting and stored orders that a call closes are now one sequence
(`perp_links.rs`), and `cancel_perp_order` uses the same removal as the engine.

## Controls

Changed in the interpreter, each of these alters the lines:

| Address | Change |
|---|---|
| `0x54952bf` | the activated order counts against the open-order cap |
| `0x58f391e` | a refused activation leaves the peer linked |
| `0x58f6498` | the peer is cancelled with code 2, not 11 |
| `0x58f649e` | the peer is not cancelled |
| `0x58f3c41` | the client-ID entry goes also when the order rests |
| `0x58f3c7c` | the order leaves the count twice when its parent took it |

One random sequence (`random_24`) pairs an order again with a third one. It showed that
`0x58f6484` clears the link of the peer, not that of the filled order, which matters only then.
In Rust, seven edits of the vectors are each reported as exactly one difference.

## Unknowns

The items under Scope. Whether the node ever builds the unusual groups used here (a resting child
of a stored parent, children of children, a child of another user) is not shown: the sequences
call the link functions directly. No byte equivalence is claimed and no gate changes.

## Reproduce

```sh
P=research/work-items/RE-006-i3915-linked-orders
python3 -B $P/verify.py            # about 1 minute with 8 processes; --save rewrites
(cd $P && sha256sum -c MANIFEST.sha256)
(cd src/exchange && cargo test --offline --locked --test whole_call_115)
```

Python 3.12 with `tools/x86_115.py`. Nothing is executed natively.

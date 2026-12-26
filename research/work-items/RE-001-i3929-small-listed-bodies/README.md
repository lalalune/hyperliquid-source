# RE-001 / #3929: two small listed functions, 0x15d86b0 and 0x59450a0 (117 B)

Both are on the function list of a component of node #115 (SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) and had no comparison window. Each rebuilt function
has the size of the whole FDE and equals it in all bytes outside its operands.

| Node function | Bytes | Raw-equal | List | Content |
| --- | ---: | ---: | --- | --- |
| `0x15d86b0` | 114 | 98 | foundation (#3906) | sets up the global latency observer `tokio_spawn_forever_scheduled` |
| `0x59450a0` | 3 | 3 | consensus (#3926) | `xor eax, eax; ret`: a callback without an effect |

`0x15d86b0` was already compiled and explained in [part-constants-03-proof](../RE-015-node115-part-constants-03-proof/README.md),
which left the registration to others. This packet compiles the same `probe.rs` against the same crate and keeps the object code.
Its four operands are the label, the constant 0.1, the constructor `0x1548bb0` (registered) through its slot, and `memcpy`.

`0x59450a0` is stored at `+0x180` by the validator constructor `0x595e810`, see
[validator-create](../RE-008-i3926-validator-create-595e810/README.md). `zero.rs` returns `false`.

## Limits

- Three bytes identify nothing. The return type of `0x59450a0` and its source are unknown. The owner consensus rests only on the
  one function that stores its address ([owned inventory](../RE-008-node115-consensus-owned-inventory/README.md), class caller-only).
- For `0x15d86b0` the types and the meaning of the 3.0 setting stay open, as the older packet says.
- No component gate changes.

The third row registered with this packet, `0x2330440` (5 B, abci, a jump to `0x2392310`), uses the body and the checked operand of
[abci-two-maps](../RE-009-node115-abci-two-maps/README.md).

## Checks

`python3 -B verify.py --rebuild` compiles both functions with rustc 1.95.0 for x86_64-unknown-linux-gnu, offline, and compares them with
`bodies.bin`, `records.json` and the node. It resolves every operand in the node and rejects one flipped bit in each compared byte.
`offline.log` is its output.

## Observer placement and independent jump check

The 114-byte observer gains 16 matching bytes. The registry keeps its
original compiler candidate. The five-byte jump at 0x2330440 was
already placed by the ABCI relocation wave. Its registry entry remains
unchanged. The last five bytes of placed.bin are an independent check
of that placement. The three-byte callback is unchanged. No new
function interval is counted.

The placement replay guards reads of both function intervals until all five
fields have been resolved. The whole image is still authenticated by digest.
For the observer, the label occurs once in .rodata. Three independent
[notional gate loads](../RE-004-i3908-spot-meta-and-px-diff/perp-notional-gates/README.md)
agree on the same copy of 0.1 despite four occurrences of that value.
Dynamic relocations identify the constructor and memcpy slots.

For the jump, the parent descriptor at 0x6430200 establishes the entry point.
Two complete 475-byte functions match the unlinked sequence outside its
nine relocation fields. Only 0x2392310 calls the constructor at 0x2d4fbc0
and [the map visitor](../RE-009-i3923-abci-root-maps-wave2-115/README.md)
at 0x2d552d0 twice in the required order. The other sequence at 0x5869e80
uses a different pair. This identifies the branch destination using earlier
packet evidence and the rest of the image, without decoding the five-byte
jump to obtain its own displacement. It does not recover general link order.

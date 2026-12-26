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

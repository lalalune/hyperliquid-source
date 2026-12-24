# RE-002: reduce-only sweep of resting order ids (0x5b7f350, 0x5b8a3a0)

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
The node was read, never run. No acceptance gate changes.

## Result

Two complete `.eh_frame` functions of 987 bytes each (1,974 B) are rebuilt from source. Both copies have
the same compiled body. Outside the 15 relocation fields of each copy every byte is equal
(1,875 raw-equal bytes in all), and every relocation field reaches the referent listed in `census.py`
(`CHECKS`). The output of every command is in [offline.log](offline.log).

| Function | Caller (FDE) | Component |
| --- | --- | --- |
| `0x5b7f350` | `0x5901dd0` | orderbook (`rust-alloc` generic) |
| `0x5b8a3a0` | `0x5909b30` | orderbook (`rust-alloc` generic) |

## What the code is

Observed in #115:

- The callers are the two copies of the order-insert function (`0x5901dd0`, `0x5909b30`; the owner table
  marks both as orderbook, and RE-004-i3908-p02a-small-readers ties `0x5901dd0` to `book/impl_insert_order.rs`).
  Each builds a `vec_deque::Iter<u64>` (two slices from the head, length and capacity of a deque),
  passes six captured references, and stores the returned `Vec<u64>` back into that deque with head 0
  after freeing the old buffer.
- The body is `SpecFromIterNested::from_iter`: two loops that call the closure `0x59442e0` until one id
  is kept, a 4-element first allocation, then an extend loop where the same predicate is inlined:
  IndexMap lookup `0x4ef4010`, bounds check of the entries with location `indexmap-2.10.0 src/map.rs:762:26`,
  an order slab of 0x110-byte entries with tag 2 skipped, a position call through a GOT slot,
  and a comparison of the order side byte (+0xd2) with the sign of the position.

Inferred: the code keeps the ids whose order still reduces the position of the user and moves the other ids
to a second list (the captured `&mut Vec<u64>`), as the predicate packet already describes.

## Source

`harness/` is the harness of RE-004-i3908-p02a-small-readers (which matched the predicate `0x59442e0`
as `check_59442e0`) with one module added, `harness/l1/src/sweep.rs`, and the codegen units of crate
`hl_i3908_p02a_l1` set to 5. The closure in `sweep.rs` has the same body as `check_59442e0`.
Type and function names are invented; `Order` and `position` are layout models from that packet.

Three details decide the bytes (controls.sh, output in offline.log; target 987 B and predicate 225 B):

- `accounts` is reborrowed (`&*accounts`) before the position call. Without it the closure captures
  `&&u64`: the predicate is 228 B and the from_iter instance 1,021 B.
- The sweep collects into `Vec<u64>` and converts with `.into()`. Collecting straight into `VecDeque<u64>`
  gives a 618 B instance with a 234 B predicate.
- Crate `hl_i3908_p02a_l1` at 5 codegen units: 987 B. At 8 units 618 B, at 16 units 637 B.

## Limits

- Relocation fields are masked in the byte comparison; `census.py` checks each one against the listed
  referent in #115 (code addresses, GOT slots, the panic location bytes and `_Unwind_Resume`).
- The two copies are separate instances in #115 (two caller copies); one compiled body is used for both.
  Their callees and data referents are the same.
- The crate layout of the node is not known; the 5-unit setting is the one that reproduces the
  inlining decisions in this harness, not a claim about the node build.

## Replay

    bash research/work-items/RE-002-node115-reduce-only-sweep-collect/build.sh OUT
    python3 research/work-items/RE-002-node115-reduce-only-sweep-collect/census.py --write OUT/a OUT/b
    python3 research/work-items/RE-002-node115-reduce-only-sweep-collect/census.py
    python3 research/work-items/RE-002-node115-reduce-only-sweep-collect/census.py --reached
    bash research/work-items/RE-002-node115-reduce-only-sweep-collect/controls.sh OUT/controls

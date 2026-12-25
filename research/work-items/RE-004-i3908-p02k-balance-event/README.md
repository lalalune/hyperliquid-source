# RE-004 (`#3908`) p02k: the spot balance event writer of node #115

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
addresses. The node was read, never run. No acceptance gate changes.

## Question

Can `0x51fcab0` (640 B), the next writer after `0x51fc8f0` (packet `RE-004-i3908-p02b-event-writers`)
on the event sink at state offset `0x798`, be reproduced from independently written Rust?

## Result

Yes, for this one function: 640 bytes, 608 raw-equal, no difference outside the 8 relocation fields.
The numbers and every masked operand are in [offline.log](offline.log).

| Function | Bytes | Component | What it does |
| --- | --- | --- | --- |
| `0x51fcab0` | 640 | assets | if the sink is open, turns a map of users to optional token amounts into a map of users to `f64` (amount divided by ten to the token wei decimals, or 0.0) and sends it with the time and a zero hash; otherwise drops the map |

## Observations from the node

- Arguments: state (`rdi`), time (`rsi`, 12 bytes), a 32-byte map moved in (`rdx`), a 16-byte `Option<u64>`
  token passed by value (`rcx`, `r8`), and a pointer (`r9`) whose `+0x20`/`+0x28` are the pointer and length
  of 0x158-byte rows. Byte `+0x49` of a row indexes a table of powers of ten at `0x7cab68`. These reads are in
  the collect function `0x5b753b0`, which this packet does not compare.
- The map is the node `L1Map` (sorted `VecDeque` of pairs, or `BTreeMap`): word 0 equal to `1 << 63` selects
  the B-tree. B-tree leaves keep the length at `+0x196` and internal nodes are 0x1f8 bytes, deque elements are
  40 bytes, and the second half of a pair reads as tag and value words, so the input is
  `L1Map<[u8; 20], Option<u64>>`.
- The output map is built by `0x4d541f0`, the `L1Map` `FromIterator` body of
  `RE-001-node115-base-l1map-from-iter` (363 B), from an 88-byte `Map` iterator. The event tag is
  `0x8000000000000004`, the fifth niche variant of the event enum.
- Only caller: a GOT call at `0x5486b59` in the block runner `0x5486720` (owner table: lead `abci`). The owner
  of this writer is not proved. It is put under `assets` because the conversion reads the spot token decimals;
  the same writer family is split between assets and exchange in `RE-004-i3908-p02b-event-writers`.

## What made it match

These are qualitative results of scratch builds; they are not part of the replay.

- The writer is compiled in the executable crate. In an rlib, rustc 1.95.0 gives the generic `from_iter`
  instance global default visibility and calls it through the GOT (`ff 15`, 6 bytes); the node calls
  `0x4d541f0` directly (`e8`). A cdylib root, one codegen unit and `-Zshare-generics=no` all kept the GOT call.
- `L1Map` is a struct around a `Small`/`Large` enum, as in `RE-010-i3924-book-user-state-from`. A bare enum
  gives the same size with the iterator tag and first word in swapped registers.
- The record literal is written time, hash, event. Time, event, hash stores the zero hash before the time.
- `from_iter` keeps `#[inline(never)]` with the sort, dedup and deque or B-tree body of the RE-001 packet.

## Modelling assumptions

- All names are invented. The rest of the event enum, the sink and the state padding are the stand-ins of p02b
  (same sizes and offsets); the variant at niche index 4 is now the balance map.
- The token row beyond the decimals byte, the spot metadata beyond the token vector and the `POW10` table are
  stand-ins. `Sink::send` is a boundary with the observed signature.
- The bodies of `from_iter`, the collect function and `Sink::send` are not claimed. The closure drop the
  writer calls (`0x51b8430`) compiles to the same 163 non-relocation bytes, but that window is already
  registered elsewhere and is not claimed here.

## Limits

Relocation fields are masked in the comparison; `census.py --operands` prints, for every field, the compiled
symbol and the place #115 refers to. They were read, not checked automatically. `0x51fcd30` (917 B), the next
function, was not attempted beyond a call listing.

## Replay

    python3 research/work-items/RE-004-i3908-p02k-balance-event/census.py --verify --rebuild
    python3 -m unittest -v tests.test_assets_p02_packets_115

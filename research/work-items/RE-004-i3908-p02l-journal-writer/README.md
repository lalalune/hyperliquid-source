# RE-004 (`#3908`) p02l: the action journal writer of node #115

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
addresses. The node was read, never run. No acceptance gate changes.

## Question

Can `0x51fcd30` (917 B), the writer after `0x51fcab0` (packet `RE-004-i3908-p02k-balance-event`) in the
GOT block `0x64ebc50..0x64ebc78`, be reproduced from independently written Rust?

## Result

Yes, for this one function: 917 bytes, 821 raw-equal, no difference outside the 24 relocation fields.
The numbers and every masked operand are in [offline.log](offline.log).

| Function | Bytes | Component | What it does |
| --- | --- | --- | --- |
| `0x51fcd30` | 917 | action-dispatch | if the journal at state `+0x928` is open, builds a 0x130-byte record (clone of the action, a u64 id, a 32-byte hash, the 20-byte user) and writes it directly, pushes it on the buffer, or, in timed mode and when the block time is known, writes it with the block height, the block time and the current time (plus 0.1 s when the delay flag is set) |

## Observations from the node

- Arguments: state (`rdi`), user (`rsi`, 20 bytes), id (`rdx`), hash (`rcx`, 32 bytes), source (`r8`).
- `0x51f5970`, called directly with the record body as out pointer, is the registered
  `<Action as Clone>::clone` (component action-wire); the body of the record is therefore the action.
- State `+0x928` is an `Option` of a 0xc8-byte journal whose mode word (niche in a `Vec` capacity at `+0x9d8`)
  selects direct write (`0x4e3af20`, foundation rolling record writer), buffer push (`RawVec::grow_one`
  through the GOT slot `0x64ebc70` to `0x5962e70`), or timed write (`0x4e3c000`). Block height is read at
  `+0xb50`, the block time (`Option<NaiveDateTime>`, date niche) at `+0xb58`, the delay flag at `+0xb68`.
- The timed path adds 0.1 s (constant `0x4593e0`) through `node115_base` `duration_from_seconds`
  (`0x15ed960`), chrono `NaiveTime::overflowing_add_signed` and `NaiveDate::add_days`, with the fallback
  value at `0x4679d0`. Every record copy is dropped by `0x51c1f00` (not compared), whose unwinding is caught
  by `panic_in_cleanup`.
- Callers: GOT calls at `0x55f4cac` (inside the registered action-dispatch window `0x55f4760`), `0x560530e`
  and `0x5867057`. The writer is filed under action-dispatch because it records dispatched actions; the
  other writers of the same GOT block are filed under assets and exchange.

## What made it match

These are qualitative results of scratch builds; they are not part of the replay.

- The writer is compiled in the executable crate (as for p02k) so that `body_of`, `write` and `write_timed`
  are direct calls; the record types and a non-generic `push_entry` live in the upstream `l1` rlib, so
  `grow_one::<Entry>` is the upstream instance called through the GOT, as in the node.
- `Entry` and `TimedEntry` use the default layout with fields declared in the order the node stores them
  (user, id, hash, body; entry, stamp, block_time, height); `const` asserts pin the observed offsets.
  `repr(C)` in memory order swapped the argument registers and the store order.
- The body is a large owned enum with a `Box<dyn Any + Send>` variant, so its drop stays out of line and can
  unwind (this gives the `panic_in_cleanup` landing pads); `write` and `write_timed` can panic.
- Timed arm: `let height = header.height; let time = header.time; if let Some(block_time) = time` and a
  by-value helper that takes `&NaiveDateTime`. Passing the date-time by value (12-byte ABI cast) or the date
  and the time separately kept an extra stack copy or an xmm spill.

## Modelling assumptions

- All names are invented. `Body` stands in for the action enum (same size 0xf0) and `body_of` for its clone;
  `write`, `write_timed` and `Sink` are boundaries with the observed signatures. The state padding follows the
  observed offsets only.
- The bodies of the callees (action clone, record writers, record drop, `grow_one`) are not claimed.

## Limits

One function. The relocation fields are masked and listed with their target operands in `offline.log`;
callee identity was checked by address, not by compiling the callees.

## Replay

```
python3 census.py --verify
python3 census.py --operands
python3 census.py --rebuild
```

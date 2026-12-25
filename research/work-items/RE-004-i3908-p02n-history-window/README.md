# RE-004 (`#3908`) p02n: the 300-second history recorders of node #115

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
addresses. The node was read, never run. No acceptance gate changes.

## Question

Can the pair `0x54df000` / `0x54df490` (1,154 B each, same code apart from state offsets that differ by
`0xb70`) be reproduced from independently written Rust?

## Result

Yes, both: 2,308 bytes, 2,158 raw-equal, no difference outside the 23 relocation fields of each function.
The numbers and every masked operand are in [offline.log](offline.log).

| Function | Bytes | Component | What it does |
| --- | --- | --- | --- |
| `0x54df000` | 1154 | assets (owner not proved) | runs the check `0x54d57b0` and returns its error unchanged; otherwise takes the first context of the vector at state `+0x7c0` (unwrap of `ok_or(error 0x156)`), pushes the block time (state `+0x60`) and a clone of the context row vector (`+0x148`) on the history deque at `+0x3d78`, then pops entries from the front while more than 100 remain and the front time plus 300 s is before the block time; returns the check result |
| `0x54df490` | 1154 | assets (owner not proved) | the same on the second state layout (`+0x1330`, `+0x48e8`; check `0x54cfa90`) |

## Observations from the node

- Arguments: result out pointer (`rdi`), state (`rsi`), a u64 (`rdx`) and a u32 (`ecx`), passed on to the
  check with a constant `false` as its second argument. The result is the 0x70-byte error envelope with the
  `0x1a2` Ok niche; the Ok payload is a `Vec<String>` (its drop is the registered `0x563a530`).
- The error built for `ok_or` is dropped by `0x44e0810` (registered action-wire error drop) on the Some path;
  on None, `Result::unwrap` fails with the message at `0x7d3212`, Debug vtable `0x648c5f8`, location `0x648b990`.
- History entries are 40 bytes: a 12-byte `NaiveDateTime` and a `Vec` of 96-byte rows. The clone `0x3da0660`
  copies each row as three 32-byte legs (16 + 8 + 4 bytes), so the rows are `Clone` but not `Copy`; popped
  rows are freed without element drops. The deque grows through the GOT slot `0x64e2780`.
- The 300 s addition is the `node115_base` `Sample + f64` code (constant `0x458f40` = 300.0, chrono add and
  the saturating fallback at `0x4679d0`), the same as in `RE-004-i3908-p02l-journal-writer`.
- Callers: `0x54df000` from `0x5435305` (function `0x5434da0`) and `0x54bd769` (function `0x54b66b0`);
  `0x54df490` from `0x5435e05` (`0x54358a0`) and `0x54b1127` (`0x54a9c70`). None of these is registered, so
  the owner is not proved; the pair stays under the allocated component, assets.

## What made it match

These are qualitative results of scratch builds; they are not part of the replay.

- One generic `State<A>::record` compiled for two `A` sizes gives the two copies.
- The check must use `self` and be called elsewhere with another flag; otherwise LLVM drops or folds those
  arguments.
- The pruning loop is `while len > 100 && front().is_some_and(|h| h.time + 300.0 < now) { pop_front() }`.
  Spellings with `front().unwrap()`, `[0]`, `match` or a copied time keep an extra 12-byte stack copy
  (8 lines differ, 16 bytes more frame).
- The history type and a non-generic `push_hist` live in the upstream rlib `harness/base` (crate
  `hl_i3908_p02n_l1`, ThinLTO imports it), so `VecDeque::grow` is the upstream instance called through the GOT.
- The recorders are compiled in the executable crate in `harness/l1` (crate `hl_i3908_p02n_bin`). The context
  lookup `first(&self.ctxs)` lives in `harness/l1/src/dex_registry/clearinghouses.rs` with its `unwrap` at
  line 11, column 29, so the compiled panic Location names `l1/src/dex_registry/clearinghouses.rs:11:29`, the one
  node #115 loads in both windows (`python3 tools/panic_locations_115.py` on this packet reports no missing location).
  Moving the lookup there left both compiled bodies unchanged (`census.py --rebuild` in [offline.log](offline.log)).

## Modelling assumptions

- All names are invented. The check `0x54d57b0` is a boundary with the observed signature; the state padding,
  the context padding and the leg field types are stand-ins with the observed sizes and offsets only.
- The error enum is the 0x70-byte, `u16`-tagged envelope of `RE-004-i3908-spot-meta-and-px-diff` with a
  variant at `0x156`.
- The callee bodies (check, clone, error drop, deque grow) are not claimed.

## Limits

Two functions. The relocation fields are masked and listed with their target operands in `offline.log`;
callee identity was checked by address, not by compiling the callees.

## Replay

```
python3 census.py --verify
python3 census.py --operands
python3 census.py --rebuild
```

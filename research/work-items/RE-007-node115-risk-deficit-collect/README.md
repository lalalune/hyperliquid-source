# RE-007: node #115 deficit collection extend 0x35c3200 (relocation-qualified, rayon dependency)

- Component ID: `risk` (task RE-007, acceptance issue #3916); `dependency: vendored-crates` (rayon 1.10.0
  code instantiated for a risk type), so it counts in the vendored-crates table, not as first-party risk credit.
- Target: Linux x86-64 `hl-node` #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Window: complete `.eh_frame` FDE `0x35c3200..0x35c3316` (278 B), newly registered (`register.py` refuses
  overlaps; no registry window overlapped it).
- Crate: [`src/node115-risk-deficit-collect`](../../../src/node115-risk-deficit-collect/) (MIT), rustc 1.95.0,
  rayon 1.10.0, tikv-jemallocator 0.6.0, ThinLTO, `-C save-temps`, v0 mangling; same lock and vendored patch
  table as `src/node115-risk-margin-table`.

## Result (from `offline.log`)

| Window | Function | Bytes | Raw-equal | Relocation fields | Non-relocation differences |
| --- | --- | ---: | ---: | ---: | ---: |
| `0x35c3200` | rayon `ListVecFolder<Deficit>::consume_iter::<Vec<Deficit>>` | 278 | 251 | 7 (28 B) | 0 |

Relocation-qualified, not raw-equal. The 7 masked fields resolve to: `memcpy` (GOT `0x64df508`, GLOB_DAT),
`_rjem_sdallocx` (GOT `0x64df4a0` -> `0x635de30`, the registered tikv-jemalloc-sys window, 3 sites),
`RawVecInner::reserve::do_reserve_and_handle` (`0x43bd910`, registered) and `_Unwind_Resume` (2 sites).
`verify.py` rejects a flipped non-relocation byte, a one-byte-shifted target window and the unmasked compare
(3 negative controls); `verify.py --rebuild` reproduces `bodies.bin` and `records.json`.

## Observations (binary)

- `callers.py 35c3200`: one direct caller, `0x442db80` (144 B FDE, unregistered).
- `0x442db80` copies a 32-byte folder (`Vec` at +0..+0x18, closure pointer at +0x18), calls `0x3beb390`
  (registered risk window `UserState::margin_deficits`) with `rsi` = item word 2 (state), `rdx` = item word 1
  (user), `cl`/`r8b` = bytes +0 and +1 behind closure word 0, `r9` = closure word 1, stack = closure word 2,
  then calls `0x35c3200(out, &acc, &deficits)` and stores the closure pointer at `out+0x18`. That is the shape
  of rayon `FlatMapIterFolder::consume` over a `ListVecFolder` (collect).
- `0x442db80` is called from the bridge helpers `0x3ec0260` and `0x3ec0cf0` (946 B each), whose loop walks a
  slice of 8-byte items, looks each up through `0x4716be0` and skips misses (filter_map) before the call.
- `0x35c3200` itself: reserve when `cap - len < n` (`0x43bd910`, element size 0x30, align 8), memcpy of
  `n * 48` bytes, `len += n`, free the consumed vector, return the folder by value.

## Inferences and unknowns

- The pipeline in `main.rs` (`par_iter` over `&[&[u8; 20]]`, `HashMap` lookup, `Params { req, cap }`) is a
  placeholder that reproduces the instance; the real key, map type and parameter struct are not recovered.
- `0x442db80` (consume) is NOT matched or registered: the rebuild inlines it into the producer's
  `fold_with`, while #115 keeps it out of line next to the inlined fold loop of its 946-byte helpers.
- The element type is the 48-byte `Deficit { asset: Option<u64>, value: i64, user: [u8; 20] }` of the
  available-margin packet; only its size and alignment reach these bytes.

## Reproduce

```sh
python3 research/work-items/RE-007-node115-risk-deficit-collect/verify.py --report
python3 research/work-items/RE-007-node115-risk-deficit-collect/verify.py --rebuild   # needs rustc 1.95.0
python3 research/work-items/RE-007-node115-risk-deficit-collect/callers.py 35c3200
python3 -m unittest tests/test_risk_deficit_collect_115.py
```

Nothing here runs the captured node.

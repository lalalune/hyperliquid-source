# RE-010 #3924: venue name handler, three router copies (relocation-qualified, 3 x 466 B)

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `action-dispatch`. Nothing is executed; the node file is only read.

## Result

`main.rs` built with rustc 1.95.0 (`-Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 -Clto=thin`, edition 2021,
`--emit=obj`) gives three 466-byte function bodies `venue_name_handler_{a,b,c}` that equal the three #115 copies
outside 14 declared four-byte relocation fields each (56 bytes). All 410 non-relocation bytes are equal in each copy.
Three windows are newly registered in `research/byte-windows/fp-action-dispatch.json`; `tools/byte_window_overlaps.py`
prints no overlap (see `offline.log`). No window was registered for these extents before.

| copy | router | router call | raw-equal | non-relocation equal | deactivate, register callees |
| --- | --- | --- | --- | --- | --- |
| 0x59f6fa0 | timed 0x55f99b0 | 0x55f9b4e | 418 / 466 | 410 / 410 | 0x55db1d0, 0x55daa20 |
| 0x59f7180 | timed 0x55faa80 | 0x55fac1e | 418 / 466 | 410 / 410 | 0x55dad50, 0x55da6f0 |
| 0x2668210 | direct 0x2bdbaa0 | 0x2bdbc52 | 412 / 466 | 410 / 410 | 0x2c5f650, 0x2c5f370 |

Total: 1,398 B registered, 1248 B raw-equal, 1,230 / 1,230 non-relocation bytes equal.

## Relocation fields (verify.py checks each one; destinations are decoded from the target, never written into the body)

- Direct calls: `deactivate` and `register` (a different pair of callee bodies per copy, so the source has three
  monomorphs via a state marker; `verify.py` requires one destination per rebuilt symbol), `_Unwind_Resume` 0x63f0a50.
- GOT calls: `_rjem_malloc` (RELATIVE slot), `memcpy` (GLOB_DAT name checked), `_rjem_sdallocx` (three sites),
  the venue name validator (RELATIVE slot to 0x446ab10, modelled as an undefined `extern "Rust"` function) and
  `alloc::raw_vec::handle_error`.
- PC32 data: the jump table (4 arms; the target arms must land on the rebuilt case labels) and three message literals,
  compared by content with the bytes at the target destination: "venue name must be between 2 and 4 characters long",
  "venue name cannot use canonical name", "venue name only accepts lower case characters". The two timed copies share
  the literals at 0x93a17d / 0x93a1af / 0x93a1d3 and have their own jump tables; the direct copy uses its own literal
  copies at 0x5f3d49 / 0x5f3d7b / 0x5f3d9f.

## Observations (in records.json and offline.log)

- Arguments: `rdi` sret result, `rsi` action (an `Option<String>`, `None` = i64::MIN niche), `rdx` user, `rcx` exchange.
- `None`: calls `deactivate(ex, user)` and returns its error or `Ok(Unit)` (tag 0xe).
- `Some(name)`: copies the string without an isize branch (malloc + memcpy), frees the copy and returns error 0x158 when
  the length is 101 or more, calls the validator, maps its result through the jump table to error 0x191 with one of
  the three messages (freeing the copy), else calls `register(ex, user, name)`.
- The 0x158 error stores the freed copy (capacity, pointer, length) as payload bytes before its tag.

## Inferences (reproduced by the build, not proven unique)

- The stale 0x158 payload comes from one `Result<String, ActionError>` local: `Ok(name)` is written first, and
  `Err(TooLong)` (a unit variant) overwrites it after the String is dropped; `r?` then copies the whole local.
  A plain `return Err(TooLong)` gives a 443-byte body with no payload stores (the negative control in `verify.py --negative`).
- Untested: the same pattern may explain the single stale word (`&a.name`) in the 0x158 payload of the 343-byte name handlers
  0x5344330 / 0x5344490 / 0x285d2e0 (not part of this packet).
- Type names (`ActionError`, `Success`, `VenueCheck`, `Exchange`) and the validator signature are a model; only layout,
  control flow, calls and literals are evidenced.

## Unknowns

- The validator 0x446ab10 itself and the `deactivate` / `register` callee bodies are not claimed.

## Reproduce

```sh
python3 research/work-items/RE-010-node115-venue-name-handlers/verify.py            # rebuild twice, compare, check records.json and rebuilt-*.hex
python3 research/work-items/RE-010-node115-venue-name-handlers/verify.py --negative # control: return-early variant must not qualify
python3 -m pytest -q tests/test_action_dispatch_venue_name_115.py
```

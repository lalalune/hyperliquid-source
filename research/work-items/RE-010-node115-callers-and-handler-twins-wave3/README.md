# RE-010-node115-callers-and-handler-twins-wave3

Clean-room offline `rustc +1.95.0` byte-match verification of **8 previously unregistered first-party `action-dispatch` (`#3924`) `.eh_frame` FDEs (`+9,108 B`, `91/91` explicit Rule-H bound relocations, `0` non-relocation diffs, `0` `crates.io` registry entries)** in Linux x86-64 node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Matched `#115` FDEs

| # | Function | `#115` VA Range | Bytes | Relocs | Key Finding |
|---|---|---|---:|---:|---|
| 1 | `admission::locate` twin | `0x4553090..0x455326d` | 477 | 5 | Exact twin of `0x24cd450` |
| 2 | Timed stream action caller | `0x5863ab0..0x586405f` | 1,455 | 19 | Exact twin of `0x27048a0` targeting timed router `0x54a3a00` |
| 3 | Timed wrapped action caller | `0x55f4d60..0x55f52d0` | 1,392 | 14 | Private `fn wrapped` targeting timed router `0x54a3a00` |
| 4 | Recording wrapped action caller | `0x55f4760..0x55f4d56` | 1,526 | 17 | Reveals exact `0xb70`-byte `recorder` at `Exchange + 0x7c0`, `record(...)` via GOT `0x64ebc68`, and 3-variant `Ctx` enum (`Nested = 1`) |
| 5 | Timed `cvalidator` handler `[17]` | `0x560fa10..0x560ff75` | 1,381 | 10 | Exact twin of `0x2c77640` |
| 6 | Recording `cvalidator` handler `[17]` | `0x560ff80..0x56104fd` | 1,405 | 10 | Confirms `Exchange` fields `>= 0x7c0` shift by `+0xb70` while `< 0x7c0` stay unshifted, plus by-value `validator: Address` |
| 7 | Timed `usd_class_transfer` handler `[51]` | `0x58c0ca0..0x58c0f80` | 736 | 8 | Inlined `self.users.get(&user).unwrap_or(&*DEFAULT_ACCOUNT)` (`users` at `+0x968`, cross-crate `LazyLock` via GOT `0x64e71a8`) |
| 8 | Recording `usd_class_transfer` handler `[51]` | `0x58c0f80..0x58c1260` | 736 | 8 | Same with `first`/`second` unshifted at `0x7b8`/`0x7b9` and `users` shifted by `+0xb70` (`0x14d8`) |

## Verification

- `python3 research/work-items/RE-010-node115-callers-and-handler-twins-wave3/verify.py --rebuild`
- `python3 -m unittest tests/test_action_dispatch_callers_and_handler_twins_wave3_115.py`
- `python3 tools/byte_window_overlaps.py`
- `make catalogue && make verify catalogue-check`

# RE-004 (`#3908` Batch 12): node #115 token event log, amount parser and spot collector FDEs

- **Component ID**: `assets` (GitHub issue `#3908`, `RE-004`)
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Coordinates**: ELF virtual addresses; bounds are exact `.eh_frame` FDEs (`tools/fde_extents.py`)
- **Build**: `rustc 1.95.0 (59807616e 2026-04-14)`, `--release --offline --locked`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, harness `l1` crate `codegen-units = 256`, `tikv-jemallocator` 0.6.0 as global allocator from `src/node115-risk-spot-keyed-refresh/vendor`, harness crates `#![forbid(unsafe_code)]`
- **Claim status**: observation for the byte comparisons; all names and field meanings are inferences. The `identity` gate stays `false`.

## Bounded question

Can five small `assets` FDEs with `spot_meta.rs` panic locations be reproduced from independently authored Rust?

## Result

5 complete first-party FDEs / 1,970 B, 0 non-relocation differences, from 5 distinct compiled bodies.

| FDE | Bytes | Raw-equal | Reloc sites | Attribution | Reconstruction |
| --- | ---: | ---: | ---: | --- | --- |
| `0x2427190..0x242734d` | 445 | 386 | 15 | first-party | `collect`: keep a spot id that has a live market |
| `0x3c4a730..0x3c4a8be` | 398 | 374 | 6 | first-party | `parse_amount`: text to token units |
| `0x51fbe10..0x51fbf68` | 344 | 312 | 8 | first-party | `log_first`: log an amount and one user |
| `0x51fc5d0..0x51fc74a` | 378 | 346 | 8 | first-party | `log_second`: log an amount, two users and a flag |
| `0x51fc750..0x51fc8e5` | 405 | 373 | 8 | first-party | `log_third`: log an amount, one user and a flag |

## Observed semantics

The three log functions share one shape. Each returns at once if the word at `+0x798` of its first argument is `i64::MIN`. Otherwise it reads the byte at `+0xb68`, calls the function in GOT slot `0x64e0990` for a 12-byte value, builds a 0xf8-byte record and passes it to `0x51ca4e0` with the byte, the 12-byte value and a copy of the 24 bytes at `+0xb50`. The record holds:

- at `+0xe8`, 12 bytes copied from `+0x60` of a context;
- at `+0xc8`, 32 bytes written by `0x421dc00` if the context's first `u32` is 1, else zeros. `log_third` also uses zeros when its flag is set;
- at `+0x00`, an event: the variant word, then the amount divided by a power of ten taken from the byte at `+0x49` of the token row.

`log_first` (`0x51fbe10`) writes variant word `i64::MIN` and adds one 20-byte user. `log_second` (`0x51fc5d0`) writes `i64::MIN + 1` and adds two users and a byte. `log_third` (`0x51fc750`) writes `i64::MIN + 2` and adds one user and a byte.

`parse_amount` (`0x3c4a730`) parses text into a 16-byte value through GOT slot `0x64e4e60` and compares it with the 16 zero bytes at `0x4553c0` through `0x5c456c0`. If that returns false the result is error tag `0x172`. Otherwise it converts the value through GOT slot `0x64e6468` with the byte at `+0x49` of the token row. Errors from both calls are passed on.

`collect` (`0x2427190`) does what `0x59443d0` (batch 11) does: if an id maps to a table row whose first `u32` is not 2, it appends the id to a list, and it always returns 0.

## Modelling assumptions

- Calling the 12-byte copy a time, the 32 bytes a hash and the 24 bytes a header is an inference from shape only.
- The record struct is declared `time, hash, event`. With `#[repr(C)]` in offset order the copies land in a different order and `log_first` is 345 B instead of 344 B.
- The stand-in for `0x421dc00` is plain arithmetic on its arguments. It has the observed argument shape only and is not claimed.
- `log_third` reads the time through a small accessor (`events/clock.rs`) that is inlined only at link time. A direct field copy gives the same length but a different order of copies. The accessor is an inference.
- The power table is built by repeated multiplication, which reproduces the target table at `0x7cab68` where decimal literals would not (for example at index 25).
- `collect` calls the index map from the `l1` crate with 256 codegen units; batch 11 needed a single unit for the other copy of this function.

## Limitations

Relocation targets are not placed: calls, GOT slots, strings, constants and `Location` pointers are masked. The panic locations, the zero constant and the power table were read separately from the target. Nothing here was executed from the captured binary.

Attempted, not matched, and not claimed:

- `0x3c1ec40` (429 B): twelve source forms tried. The main loop matches, but the iterator setup does not; the best form is 445 B.

## Replay

```sh
p=research/work-items/RE-004-i3908-b12-event-log-amount-and-collect
PYTHONDONTWRITEBYTECODE=1 python3 "$p/census.py" --verify --rebuild
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests.test_assets_i3908_b12_event_log_amount_and_collect_115
```

The rebuild compiles the vendored jemalloc C source, so it needs `make` and a C compiler.

Negative controls in the test module: a flipped non-relocation byte in each window, a shifted FDE bound and a foreign dependency tag must each fail verification. Output: [offline.log](offline.log).

## Operand content (2026-12-19)

The windows are byte-equal outside relocation fields. The operand-content audit (tools/operand_audit_115.py) compares the constants, strings, statics and panic locations behind each relocation with what node 115 loads. 0x2427190 reported the spot index at spend.rs:46:51 and 0x3c4a730 the token lookup at parse.rs:58:48, while node 115 reports l1/src/spot_meta.rs:590:25 and :119:33. harness/l1/src/spot_meta.rs now holds SpotMeta::spot and Meta::token on those lines (as in batches 2, 3 and 8), and both functions call them. No function body changed. After the change all 5 windows pass the audit, and census.py --verify --rebuild reproduces every committed body. The log is at the end of offline.log. Byte counts are unchanged.


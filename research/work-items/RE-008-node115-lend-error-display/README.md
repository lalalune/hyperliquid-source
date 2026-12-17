# Borrow/lend error Display helpers of the action-wire error message (#115)

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The captured binary is read, never executed. Component: `action-wire` (issue #3912); found from the abci part list (#3923).

# # Result

`harness/` (rustc 1.95.0, opt-level 3, thin LTO, 16 codegen units, overflow checks, no crates.io dependencies) compiles to
three functions that equal the #115 functions outside their relocation fields, and every relocation field refers to the same
thing on both sides (`verify.py`, log in `offline.log`):

| #115 function | Bytes | Source | Relocation fields |
| --- | ---: | --- | --- |
| `0x41c8ab0` | 362 | `<BorrowLendError as Display>::fmt` (`harness/lend`) | 15: 11 strings, jump table (12 entries), `Usd` Display slot, fmt template, `core::fmt::write` slot |
| `0x41c6930` | 58 | `<&FastCancelError as Display>::fmt` (`harness/app`) | 2 strings |
| `0x41c68e0` | 39 | `<&LendActionError as Display>::fmt` (`harness/app`) | `Internal error` string, slot of `0x41c8ab0` |

459 bytes in all, 383 of them outside relocation fields and all equal. The GOT slot targets are compared by body:
`0x44e5c20` (already registered as an FDE twin) equals the harness `<Usd as Display>::fmt`, `0x1680500` equals `core::fmt::write`.

# # Observed

- Both `<&T as Display>::fmt` helpers are referenced only from the action-wire error Display `0x46ef710` (lea at `0x46f13a0`
  and `0x46f104c`, the fmt function of a format argument). `0x41c8ab0` is reached only through GOT slot `0x64ea670`, used
  only by `0x41c68e0`. So all three are attributed to action-wire.
- `0x41c8ab0` switches on the byte tag through a 12-entry jump table at `0x7c639c`; the variant order in `harness/lend` is
  that tag order. Tag 7 formats `Minimum amount supplied is ${}` with an f64 1.0 built on the stack and passed to a 50-byte
  Display that writes the inner f64 with `{}`.
- `0x41c68e0` compares the tag with 12 (the niche after the 12 lend tags) for `Internal error`, else tail-calls `0x41c8ab0`
  through the GOT (a separate crate in the harness gives the same unrelaxed GOT jump).
- `0x41c6930`: tag 1 is `Order not eligible for fast cancel.`, every other tag `Order was never placed, already canceled, or filled.`

# # Inferred, not proven

- Type and variant names are ours; only messages, tag order and layout come from #115. Whether the source used
  thiserror or a hand-written match is not decided: both compile to the same `write_str` tail calls here.
- The 1.0 may be a named constant behind a function or a conversion; a promoted `const` gives a `lea` of rodata instead (tried, differs).

# # Toolchain notes

- `verify.py` is the binder of `RE-008-node115-serde-json-newtype-variant` with one addition: rustc 1.95 `fmt::Arguments`
  templates (a byte below 0x80 is a literal of that length, 0xc0 a plain placeholder, 0 the end) are compared byte for byte
  through the end mark. Other template forms are not accepted.
- `main.rs` formats one f64 with `{:?}`. Without it, LTO specialises `float_to_decimal_common_shortest` (min_precision always
  0) and the core f64 Display loses the `xor edx, edx` that #115 has. Negative control in `offline.log`: that build rejects
  `0x41c8ab0` and `0x41c68e0` (body of f64 Display differs).
- The `exit` lines after grep-filtered commands in `offline.log` are the grep status; the PASS/PARTIAL lines are the verdict.

# # Replay

```sh
python3 -B research/work-items/RE-008-node115-lend-error-display/verify.py
python3 -B research/work-items/RE-008-node115-lend-error-display/verify.py --two-builds
python3 tools/run_tests.py --only tests/test_action_wire_lend_error_display_115.py
```

The first command builds offline and checks `records.json` and `bodies.bin`. No gate changes.

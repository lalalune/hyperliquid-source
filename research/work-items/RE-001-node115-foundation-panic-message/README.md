# Foundation thread panic payload to String (#115)

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The captured binary is read, never executed. Component `foundation`, first-party `base/src/lu.rs`.

## Result

`harness/` (rustc 1.95.0, opt-level 3, thin LTO, 16 codegen units, overflow checks, jemalloc) builds a function equal to
`0x1561f10..0x1562120` (528 B) outside its 19 relocation fields: 452 of 452 bytes. `verify.py` binds every field and
`--two-builds` finds 1,441 named functions identical in a second build ([offline.log](offline.log)).

This closes the row "Panic conversion, different registers" of
[RE-001-node115-foundation-supervision](../RE-001-node115-foundation-supervision/README.md). The only change to its source is
the first conversion: `.map(|s| s.to_string())` becomes `.map(ToString::to_string)`.

## Observed

- One direct caller, `0x15ec481` in the thread monitor `0x15ec360` (Locations `base/src/lu.rs:162`, `:174`, `:183`), after
  `JoinInner::join` (`0x15b8810`) returned an error. The result is formatted after
  "crashing because thread_spawn_forever ended with error, err=".
- Arguments: return slot, payload pointer, payload vtable. Vtable slot +0x18 (`type_id`) is called and compared with two
  16-byte constants, `0x4503e0` then `0x454c30`. They equal the harness constants of `TypeId::of::<&str>()` and `String`.
- Only the last path moves the payload to the stack and formats it with `0x14cb200` (Debug of the opaque payload). The other
  paths release it through the closure drop `0x156ad40`.

## Controls

- Negative: the closure form `.map(|s| s.to_string())` and `.map(|s| String::from(*s))` alone in the
  same harness give 528 bytes with the return slot and payload registers swapped (404 of 452 bytes equal). `if let` and
  `match` returns without the intermediate `Option` give 448 to 573 bytes.
- `.copied().map(String::from)` and `if let Some(s) = .. { Some(s.to_string()) } else { None }` also match, so the exact
  spelling is not determined.
- `verify.py` flips a bit in every byte: only relocation fields may differ.

## Not claimed

- The function name and signature spelling are inferred. `0x14cb200` is compared by its first 16 bytes here; its body is a
  separate registered window. `_rjem_malloc` and `_rjem_sdallocx` are identified by their registered windows.
- The monitor `0x15ec360` is still unequal (889 against 890 bytes, block order). No gate changes.

## Replay

```sh
python3 -B research/work-items/RE-001-node115-foundation-panic-message/verify.py --two-builds
(cd research/work-items/RE-001-node115-foundation-panic-message/harness && cargo +1.95.0 test --offline --locked -p base --lib)
python3 tools/run_tests.py --only tests/test_foundation_panic_message_115.py
```

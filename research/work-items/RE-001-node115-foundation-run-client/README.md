# Foundation client thread body: run-client with the API route (#115)

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The captured binary is read, never executed. Component `foundation` (first-party base crate). Issue #3906.

## Result

`harness/` (rustc 1.95.0, opt-level 3, thin LTO, 16 codegen units, overflow checks, jemalloc) builds `rc::run_client`,
equal to `0x155f8d0..0x155f9d2` (258 B) outside its 12 relocation fields: 210 of 210 bytes. `verify.py --two-builds`
finds 1,448 named functions identical in a second build ([offline.log](offline.log)).

```rust
pub fn run_client(mode: u8) -> ! {
    let arg = format!("--api-url {}", ApiUrl::from_chain_tag(mode));
    let entry = prepare("run-client", arg, 2, 1, None);
    dispatch(vec![entry])
}
```

`ApiUrl` is `src/node115-base/src/api_url.rs` unchanged; its `Display` body is bound to the registered `0x1551630`.

## Observed

- [RE-015-build-selection-115](../RE-015-build-selection-115/README.md) traces the std thread closure `0x15b8cd0` reading the
  mode byte at +0x28 and calling this body through a RELATIVE slot (`production::start` spawns `client(mode)`).
- The packed selector `0x0002000300040006 >> (mode << 4)` is `ApiUrl::from_chain_tag` inlined (words 6, 4, 3, 2).
- fmt template `--api-url {}` and string `run-client` (10 B); the builder `0x1564b30` gets mode bytes 2 and 1 and a
  by-reference `None` (`0x8000000000000000`, the `Option<String>` niche) as its seventh, stack argument.
- One 0xb0-byte allocation, memcpy of the entry, a one-element Vec passed to `0x1565f40`, which does not return.
- The landing pad drops the entry with a direct call to `0x1569d40` (same crate); Display, builder and dispatch are
  called through GOT slots (other crate), so the harness puts them in crate `base` and `run_client` in `app`.

## Inferred and stand-ins (not claimed)

- `prepare`, `dispatch` and `Entry` are stand-ins with the observed ABI: same argument registers, an `Option<String>`
  last argument, 0xb0-byte result. Their bodies differ from `0x1564b30`, `0x1565f40` and `0x1569d40`; `targets.json`
  lists these three as identified callees (with the reason) and their windows stay unregistered.
- `Entry` follows the drop at `0x1569d40` (String +0, Vec<String> +0x18, String +0x30, Box<dyn> +0x58, four descriptors
  closed unless +0x80 == 2) only as far as needed to keep its drop glue out of line. Two extra owners of an entry
  (`keep`, `keep2`) are needed for that: with one user the glue is inlined into the landing pad.

## Negative results (this harness, same settings; outputs not kept in offline.log)

- `let which = ApiUrl::from_chain_tag(mode);` with `format!("--api-url {which}")` as a call argument: 258 B once the drop
  is out of line, but a 0x110 frame; `which` lives to the end of the function and does not share the entry slot
  (target: 0xe8 frame, `which` and the entry both at rsp+0x38).
- `dispatch(vec![prepare(..)])` in one expression allocates the box before the call and writes the entry into it (301 B).
- Entry drop glue with a single user is inlined into the landing pad (519 B and 547 B bodies).

## Reproduce

`python3 verify.py --two-builds` (checks records.json and bodies.bin); `tests/test_foundation_run_client_115.py` checks
the stored body offline against the target.

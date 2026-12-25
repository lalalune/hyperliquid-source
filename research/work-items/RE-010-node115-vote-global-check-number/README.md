# RE-010 · node #115 · check_number of the vote_global number parsers (0x41d5960)

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component `action-wire`.
The captured node was only read, never executed.

## Result

0x41d5960 (501 bytes, one .eh_frame FDE) equals the compiled `ext::check_number` of this workspace
outside its 4 relocation fields: 487 of 501 bytes are raw-equal and the other 14 bytes are the fields.
Each field leads to the function that the source names:

| Source symbol | #115 destination | Kind |
| --- | --- | --- |
| `parse_decimal` | 0x43099f0 | GOT |
| `Decimal::to_f64` | 0x5c44b40 (rust_decimal 1.36.0 `to_f64`) | GOT |
| `drop_in_place::<Error>` | 0x42320d0 | direct, twice |

The only pointer to 0x41d5960 is GOT slot 0x64e6c10. It is read once each by the four registered
vote_global parsers 0x28d8ad0, 0x28d8c30, 0x53a2970 and 0x53a2ad0
([RE-010-i3912-vote-global-number-parsers](../RE-010-i3912-vote-global-number-parsers/README.md)). No
direct call exists. Component `action-wire` follows those callers (the abci part list had allocated it by address).

## What the function does

```rust
fn number(text: &str) -> Result<f64, Error> {
    parse_decimal(text)?.to_f64().ok_or(Error::NotANumber)
}

pub fn check_number(text: &String) -> Result<(), Error> {
    if text.len() > MAX_TEXT {          // 100
        return Err(Error::TooLong);     // 0x158
    }
    if number(text).is_ok_and(|value| value < 0.0) {
        return Err(Error::Negative);    // 0x154
    }
    Ok(())                              // tag 0x1a2
}
```

- Observation: only text over 100 bytes (0x158) and a number below zero (0x154) are refused.
  When the decimal parse fails, or the decimal has no f64 value, the error is released (0x42320d0) and
  the result is still `Ok`. The parent packet's README says that check_number refuses the second case with
  0xaf. That came from a partial reading and is wrong: the 0xaf error is built and then released.
- Observation: the error 0xaf is built before the `to_f64` result is tested, so it is also released on
  success (`ok_or` with an eager argument).
- Inference: the callers then hand the same text to `parse_number` (0x421e630), which does the
  real parse, so this check only rejects long and negative text early.

## Source forms compared

[variants.py](variants.py) compiles six bodies of `check_number` from [variants/](variants/) in the same
workspace (see [offline.log](offline.log)). Only `is_ok_and` (vC, the form in
[ext/src/lib.rs](ext/src/lib.rs)) gives the target's code. Nested `if let` (vA, 512 bytes), a match guard
(vB, and the expression form vF, 525), `if let` with an inner return (vD, 499) and `let else` (vE, 486)
duplicate the return tails that #115 merges into one `mov word ptr [rbx], ax`.

## Build

Workspace copied from the parent packet ([app](app/src/main.rs), [ext](ext/src/lib.rs)) with the decimal
stand-ins and the error type moved into their own crate [dec](dec/src/lib.rs), so that `parse_decimal` and
`to_f64` are reached through the GOT as in #115. `dec` only stands in for 0x43099f0 and 0x5c44b40; the
error enum only reproduces the 112-byte layout, the u16 tag and the target's tags 0xaf, 0x154, 0x158 and
0x1a2. Its other variant names are not the target's. rustc 1.95.0, opt-level 3, overflow checks,
ThinLTO, 16 codegen units, tikv-jemallocator 0.6.0.

## Unknowns

- The real `parse_decimal` (0x43099f0) and `parse_number` (0x421e630) are not rebuilt here.
- The stand-in `parse_decimal` cannot return a negative decimal, so the Rust tests do not reach the 0x154 path.

## Evidence

Change types: non-ui

Proof of change: [records.json](records.json) and [bodies.bin](bodies.bin) hold the compiled body and its
relocations. [verify.py](verify.py) replays them against the target (`python3 -B verify.py`) and rebuilds them
(`--build DIR`). [tests/test_vote_global_check_number_115.py](../../../tests/test_vote_global_check_number_115.py)
rejects a change of any byte outside a relocation, an exchanged destination, a shortened bound and a changed body.
One window, `node115-vote-global-check-number-41d5960`, in
[research/byte-windows/action-wire-vote-global-check-number.json](../../byte-windows/action-wire-vote-global-check-number.json).
No acceptance gate changes.

Test results and runtime logs: [offline.log](offline.log) has two clean builds with an empty Cargo cache, the
replay, the Rust tests, the six source forms and the Python tests.

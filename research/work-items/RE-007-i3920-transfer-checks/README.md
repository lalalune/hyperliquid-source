# RE-007 #3920: transfer check and free room of one dex

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Address | Bytes | Raw-equal | Relocation fields | Differing outside them | Source |
| --- | --- | --- | --- | --- | --- |
| `0x2a83ae0` | 872 | 788 | 21 (84 bytes) | 0 | `src/act/transfer.rs` |
| `0x2a88650` | 971 | 849 | 31 (124 bytes) | 0 | `src/act/room.rs` |

Names are ours. Offsets below are from the exchange state.

## 0x2a83ae0

Takes a dex index, a user and an amount (tag 0 and 1 with a value, tag 2 for everything) and gives the collateral token, the
amount in wei and the amount as signed USD.

- A dex index out of range panics with error `0x156` at `l1/src/dex_registry/clearinghouses.rs:11:29`.
- `0x15`: the user has a row in the map at `+0x1588`, and the collateral token is not 0 or the byte at `+0xb7` of the row is 0.
- Tag 2 takes the net value `0x4479470` with mode 2 as the amount. Wei is 100 times the amount, 0 for a negative one.
- `0x106`: the product does not fit 64 bits, or (tag 0) `0x3bf4fa0` refuses the wei in the spot state at `+0x80`.
- Tag 0 or 1 with an amount above the signed 64-bit range panics at `l1/src/qtys/mod.rs:847:1`.
- `0x34`: (tag 1) the available balance `0x446bdd0` is below the amount.

`0x2c64870` calls it with tag 2 for every dex.

## 0x2a88650

Called only by `0x2a88a20`, for a dex other than 0.

- Free balance, first way (collateral token 0): net value `0x447c3b0` of dex 0 with mode 4, at least 0. If the token is not the
  collateral of dex 0, it makes the text `token mismatch` (error `0x17d`), releases it and returns 0.
- Free balance, second way: total less hold of the user's spot row for the token, divided by 100. A hold above the total is
  reported at `l1/src/qtys/impl_wei.rs:6:1` and counts as 0.
- If the dex has limits (`+0x378`), the result is at most the cap at `+0x488` less the use at `+0x4a8`, at least 0.

## What the equal code says about the source

- The account row is read by a function that returns `Option<bool>` and is inlined by thin LTO. With `Option<&Account>` or with
  the test inside that function the registers differ.
- Wei is `usd = if ntl > 0 { ntl } else { 0 }` first and the checked product after it.
- An error of the free balance goes through `map_or(0, ..)`. With `unwrap_or_default` or `let .. else` the code differs.
- The parameter that chooses the way is an aggregate of eight bytes passed in a register. The node tests bit 0 of its first
  byte. The caller sets the rest to zero, so the other fields and the type are **unknown**.

These are inferences from equal code. The split into crates and codegen units is ours: `l1` 1, `st` 3, `act` 256. With 16 units
for all three, `0x2a88650` keeps its bytes and `0x2a83ae0` does not (727 bytes).

## Operands

records.json has the destination of each of the 52 fields. None is wrong or unknown. Checked against the node:

- same symbols: `_rjem_malloc`, `_Unwind_Resume`, `memcmp`, `unwrap_failed`, `panic_in_cleanup`, `handle_error`, `Once::call`;
- equal bodies: the two ring searches `0x24cd450` (477 bytes) and `0x45584b0` (289 bytes);
- equal text, panic locations (file name, line and column) and vtable sizes;
- equal bodies behind the vtables `0x6447488` (`Debug` of `TryFromIntError`, `0x2a5dd20`) and `0x6476b20` (`0x3ced300`, `0x3c4c590`).

Different by construction, not compared and not credited:

- stand-in bodies with the signature that the calls show: `0x4479470`, `0x447c3b0`, `0x446bdd0`, `0x3bf4fa0`, `0x4716cc0`, `0x4524e40`;
- the releases `0x44e0810` and `0x2aae850` and the `Debug` function `0x46ef6d0` of the error. The stand-in `Error` has the size,
  the alignment and the tags used here, but invented payloads;
- the `Debug` function of `TryFromIntError` behind the vtable `0x648c598` (field `+0x332` of `0x2a83ae0`): the same function of core,
  but the copy that this build puts there has 304 bytes and the node's `0x43cce10` has 293;
- the initializer of the shared empty spot rows at `0x64fd958`, reached through the closure vtable at `0x6476b20`.

`release_rows` and `value` in `src/act/room.rs` are not functions of the node. They keep the release of `Result<Usd, Error>` a
function of its own, as it is there.

## Reproduce

```sh
python3 -B research/work-items/RE-007-i3920-transfer-checks/check.py             # stored bodies against the node, with corruption controls
python3 -B research/work-items/RE-007-i3920-transfer-checks/check.py --rebuild   # rustc 1.95.0 with the x86_64-unknown-linux-gnu target; offline
```

Nothing is linked or run. `offline.log` is the output of the second command. No progress gate changes.

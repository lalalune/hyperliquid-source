# RE-010 · User abstraction and sub-account ownership

Component `action-dispatch`. Linux x86-64 node #115 at
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static inspection only. Addresses are linked VAs.

## Observed entries and inputs

| Index | Action | Central | Direct | Timed | Mode in r8d |
|---|---|---|---|---|---|
| 73 | UserDexAbstraction | 0x2c1bcb0 | 0x2399630 | 0x58c1e20 | Increment byte +0x3d with wrap, then zero-extend |
| 76 | UserPortfolioMargin | 0x2c048a0 | 0x2399a10 | 0x58c2160 | Three times unsigned byte +0x3d plus one |
| 77 | UserSetAbstraction | 0x2c0e420 | 0x23997d0 | 0x5344f90 | Dword +0x3c |

The offsets above start after the eight-byte action tag. The three central
entries check both prior keys, then admit the effective user with an empty
set and a zero reducing flag. All nine handlers compare the 20 bytes at
payload +0x28 with the **original** caller. Matching bytes skip ownership
lookup. Otherwise 0x2c00d20 (central and direct) or 0x54edf00 (timed)
checks the indexed table at exchange +0x3ca0. The lookup has empty,
single-row and hashed paths. A hit must contain the original caller in
the row's 20 bytes at +0x1c. No override lookup occurs in these helpers.

At 0x2c00e37 the failure branch stores the caller at +2 and at 0x2c00e46
loads tag 0xeb. It then copies the requested account at +22. The
[error display](../action-wire-error-display-115/arms.tsv) at index 235
and its [arguments](../action-wire-error-display-115/template-args.tsv)
support the sub-account interpretation. Success uses the 0x1a2 niche
and copies the requested account at +2.

All nine pass the selected account, original caller, mode and flag 1 to
0x2c767d0 or its timed counterpart 0x560eb10. Both consume the low byte
of the mode and test the flag. The direct versions place the caller copy
between the initial load and the final mode calculation for 73 and 76.
The difference between the byte and dword arithmetic matters for the
call register. Values outside the normal input domain are static boundary
controls. No claim is made that the wire decoder accepts them. Returned
success becomes tag 14, errors become tag 15 with the error payload.

## Implementation and comparison scope

`src/action-dispatch/src/selection.rs` supplies the recovered call arguments
to the central continuation. `aliases.rs` separates raw indexed ownership
from admission resolution. The Rust tests cover caller overrides, missing
and incorrect rows, corrupt tables, prior-key ordering, short input and
mode arithmetic. Truncation and malformed-table errors are safe projection
checks. The exchange update, its state changes, and delegated failures
remain outside these windows.

The independent Rust comparison adapts the MIT fallible-handlers
experiment. It builds the same code in separate crates for the timed and
ordinary instantiations, with distinct symbols bound to their own call
targets. The shared admission checks and the two updates are opaque.
An early inlined central body was 11 bytes short in each arm with two
stack destinations exchanged. A separate inline function for the
post-admission step matched. Comparing the table value by reference
also shortened the helper from 368 bytes to 342. Copying the registered
owner before comparing the two optional values matched both helpers.

[records.json](records.json) preserves target and source extent hashes,
call destinations, input hashes, flags and all raw differences.
[rebuilt.hex](rebuilt.hex) contains unlinked rustc output. All 11
complete FDEs match the corresponding whole object functions after
masking only the 65 four-byte PC32, PLT32 and GOTPCREL operands
with addend −4. Each operand is checked against its decoded destination.
7,196/7,435 bytes agree raw and 7,175/7,175 agree outside those operands.
No complete body matches raw. Only the three central entries belong to
the [105-FDE dispatch map](../RE-010-node115-action-dispatch-closure/README.md).
Full component identity remains open.

## Evidence

Change types: non-ui

Test results: Linux x86-64, base `043140db1f03cf49f10d462436a5f385ad28abb3`.
[Offline log](validation.txt) with two dependency builds, four Python
checks and 54 passing Rust release tests. Clippy passed with seven existing
cfg warnings in vendored secp256k1. Reproduce from the repository root
with the locked offline dependencies available.

```sh
a=research/work-items/RE-010-node115-user-abstraction
export PYTHONDONTWRITEBYTECODE=1
python3 "$a/verify.py" --rebuild
python3 -m unittest -v tests.test_action_dispatch_user_abstraction_115
cargo +1.95.0 test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml
cargo +1.95.0 clippy --offline --locked --all-targets --manifest-path src/action-dispatch/Cargo.toml -- -D warnings
(cd "$a" && sha256sum -c MANIFEST.sha256)
```

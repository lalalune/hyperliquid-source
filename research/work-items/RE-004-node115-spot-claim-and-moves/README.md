# RE-004 (#3908): spot reward claim and balance charge handlers of node #115

- **Component ID**: `assets` (GitHub issue #3908, `RE-004`)
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Coordinates**: ELF virtual addresses; bounds are exact `.eh_frame` FDEs
- **Build**: `rustc 1.95.0 (59807616e 2026-04-14)`, `--release --offline --locked`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, harness `l1` crate `codegen-units = 4`, indexmap 2.10.0 / hashbrown 0.15.4 and `tikv-jemallocator` 0.6.0 from the vendored copies under `src/`, harness crates `#![forbid(unsafe_code)]`
- **Claim status**: observation for the byte and unwind comparisons; all names and field meanings are inferences. No gate changes.

## Bounded question

Can the callees `0x54e2920` and `0x54e3740` of the spot transfer code (and their copies `0x54e3030`, `0x54e3f00` for the other state layout) be reproduced from independently authored Rust?

## Result

4 complete first-party FDEs / 7,556 B, 0 non-relocation differences, 7,012 B raw-equal. Call frame program, landing pads and type table are equal too ([unwind.log](unwind.log)).

| FDE | Bytes | State layout | Reconstruction |
| --- | ---: | --- | --- |
| `0x54e2920..0x54e3026` | 1798 | rows `+0x968`, sink `+0xb9b` | `claim`: credit a user's outstanding per-token rewards |
| `0x54e3030..0x54e3736` | 1798 | rows `+0x14d8`, sink `+0x7c0` | the same |
| `0x54e3740..0x54e3efc` | 1980 | rows `+0x14d8` | `charge`: take a request's amount from a user's spot balance |
| `0x54e3f00..0x54e46bc` | 1980 | rows `+0x968` | the same |

The two layouts are the ones already seen in `RE-004-i3908-b15-token-credit-events`; the harness instantiates one macro body per layout.

## Observed semantics

`claim(state, user)`:

1. Calls `0x3c17fc0` on the part of the state at `+0x7d8` (`+0x1348`) with the user and the spot metadata. It returns an error (copied out) or a vector of `(token, amount)`.
2. For each pair, takes a scale: 0 for token 0, else the value in the deque-or-B-tree map at state `+0x318`, else `0x3c49360(meta, token)`.
3. Calls the balance update `0x3bfa910` with direction 0, the amount and the scale.
4. Values the amount: `amount / 100` for token 0; otherwise 0 without a price (`0x3bf61d0`) and else `0x434f790`, capped at 10^16 unless the token is number 1 or is named `HYPE`.
5. Adds a ten-thousandth of that value to `+0x10` of the user's row (`l1/src/qtys/impl_ntl.rs:683:1` on overflow).
6. Sends one event with capacity-niche tag 17, the token name and the amount in token units, for a one-user list, with the time at `+0x60` and the hash from `0x421dc00` (zero unless the word at `+0x00` is 1).

`charge(state, payer, user, request, mark)` returns `Result<(f64, String), Error>`. The request is a three-way enum: nothing, a token with an amount, or a dex index with an amount; the second and third also carry a flag byte.

- Nothing: sets the byte at `+0x3e` of the user's row if `mark` is set; returns 0.0 and an empty string.
- Dex index: the token is the word at `+0x58` of the 0x510-byte dex row; a missing row panics at `l1/src/dex_registry/clearinghouses.rs:11:29`.
- If `0x3bf4b00` refuses the amount, returns error `0x105` with the token name and a one-element `(token, amount)` list.
- Otherwise debits the payer (`0x3bfa910`, direction 1), subtracts the valued amount from the payer's row `+0x10` and adds the amount to the per-token totals at `+0x5b0`.
- If the request's flag is set, clears `+0x3e` of the payer's row and calls `0x54ef7b0` (`0x54ef2c0`) for the user. If `mark` is set, sets `+0x3e` of the user's row.
- Returns the amount in token units and the token name.

## Modelling assumptions

- The functions listed in `state.rs` as boundaries are stand-ins and are not claimed as matches. Each one may panic (`boundary()`): with stand-ins that the compiler can prove not to unwind, `claim` comes out at 1,780 B with another register allocation, because the target treats every call in the loop as able to unwind.
- The value of an amount is computed and converted to signed in one function (`Ledger::signed_ntl`). With the conversion in the caller the bytes are the same but one landing pad differs.
- `Dexes::row` must have external linkage. As a crate-private function its argument gets promoted and the row pointer is loaded two instructions earlier than in the target.
- `UNCAPPED` lives in its own crate so that the comparison with `HYPE` stays a memory comparison.
- `codegen-units = 4` keeps `Rows::row_mut` next to `IndexMap::hash`, which gives the target's order (hash the caller's key, then copy it). With 16 or 256 units the key is copied first.
- Error, event and row types model only the observed tags, fields and sizes. Extra `other_*` functions exist only to keep shared helpers out of line.

## Limitations

Relocation targets are not placed: calls, GOT slots, constants and `Location` pointers are masked in the byte comparison. [offline.log](offline.log) has the separate audit of the operand contents. Nothing here was executed from the captured binary. The meaning of the flag at row `+0x3e` is not established.

## Replay

```sh
p=research/work-items/RE-004-node115-spot-claim-and-moves
PYTHONDONTWRITEBYTECODE=1 python3 "$p/census.py" --verify --rebuild
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/run_tests.py --only tests/test_assets_spot_claim_and_moves_115.py
```

The rebuild compiles the vendored jemalloc C source, so it needs `make` and a C compiler. Negative controls in the test module: a flipped non-relocation byte in each window, a shifted FDE bound and a foreign dependency tag must each fail verification.

# RE-004 (`#3908` Batch 3): node #115 balance, spend and outcome-name FDEs

- **Component ID**: `assets` (GitHub issue `#3908`, `RE-004`)
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Coordinates**: ELF virtual addresses; bounds are exact `.eh_frame` FDEs (`tools/fde_extents.py`)
- **Build**: `rustc 1.95.0 (59807616e 2026-04-14)`, `--release --offline --locked`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, harness `l1` crate `codegen-units = 256`, 0 external crates, `#![forbid(unsafe_code)]`
- **Claim status**: observation for the byte comparisons; all names and field meanings are inferences. The `identity` gate stays `false`.

## Bounded question

Can the dossier FDEs `0x3c0f570`, `0x3c479c0`, `0x3f10820`, `0x4479470` and `0x45274c0` be reproduced from independently authored Rust? `0x3c479c0` and `0x45274c0` were recorded as attempted and unmatched by `RE-004-i3908-b2-asset-lookups`; this packet closes both.

## Result

5 complete first-party FDEs / 1,261 B, 0 non-relocation differences.

| FDE | Bytes | Raw-equal | Reloc sites | Reconstruction |
| --- | ---: | ---: | ---: | --- |
| `0x3c0f570..0x3c0f662` | 242 | 196 | 12 | `base_balance_within`: whether a user's whole base balance, in size units, is at most a limit |
| `0x3c479c0..0x3c47ad5` | 277 | 253 | 6 | `spent_token_and_wei`: token and wei amount an order spends |
| `0x3f10820..0x3f1093e` | 286 | 266 | 5 | `scaled_div_ceil`: `ceil(amount * 10^decimals / divisor)` in 128 bits |
| `0x4479470..0x4479585` | 277 | 218 | 15 | `net_account_value`: first minus second `0x3beb980` sum for a user |
| `0x45274c0..0x4527573` | 179 | 164 | 4 | `spot_name`: wire name of a pair whose base may be an outcome token |

## Observed semantics

- `0x3c0f570`: returns `false` when its fifth argument is 0. Otherwise it indexes the pair (`spot_meta.rs:590:25`), fetches the user row (`0x4716cc0`, owner `+0x370`) or a lazily built default, copies both token indices for `0x46de680`, converts the first total with `0x434f580` and returns `limit >= size`.
- `0x3c479c0`: a buy spends `px * sz` of the token at pair `+0x08`; a sell spends `sz * 10^(byte[+0x49] - byte[+0x48])` of the token at pair `+0x00`. Either product overflowing returns the token with no amount. An absent token and an unrepresentable power panic (`119:33`, `1206:57`).
- `0x3f10820`: the numerator is a full 128-bit product and the quotient rounds up. A quotient above `u64::MAX` yields 0, not a saturated value. The body has no divisor-zero test before the 128-bit division call.
- `0x4479470`: the subtrahend must fit `i64` (`unwrap` at `0x4479560`). An overflowing subtraction reports through `0x4524e40` and then saturates.
- `0x45274c0`: for an outcome base token the id is `100_000_000 + 10 * outcome + side`, each step saturating; every other case uses the pair index. `0x46aa470` renders the id.

## Modelling assumptions

- `Users::get`, `token_totals`, `wei_to_sz`, `account_sums`, `quantity_alert`, `outcome_of_token` and `spot_wire_name` are call boundaries. Their bodies here are stand-ins and are not claimed as matches.
- `0x3c479c0` needs each product converted to a `Result` before the branches join; with `Option` directly, LLVM merges the two overflow checks (281 B).
- `0x45274c0` needs an addition that tests overflow and then saturates. A plain `saturating_add` gives 180 B.
- The divisor of `0x3f10820` is typed non-zero only because the target has no zero test.

## Limitations

Relocation targets are not placed: calls, GOT slots, statics and `Location` pointers are masked. The panic locations and callee addresses above were read separately from the target. The second argument pair of `0x4479470` and the meaning of the `0x3beb980` sums are unresolved. Nothing here was executed from the captured binary.

Attempted, not matched:

- `0x5a22ef0` (299 B): best 299 B with 8 differing bytes, the load order of the token-row count and the second token index.
- `0x421b2e0` (331 B): best 331 B with 19 differing bytes, mainly `cmp 1; ja` where the target has `cmp 2; jae`.
- `0x44881b0` (335 B): best 416 B, because the target keeps the BTree search `0x35be560` out of line.

## Replay

```sh
p=research/work-items/RE-004-i3908-b3-balance-and-spend-values
PYTHONDONTWRITEBYTECODE=1 python3 "$p/census.py" --verify --rebuild
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests.test_assets_i3908_b3_balance_and_spend_values_115
```

Negative controls in the test module: a flipped non-relocation byte in each window and a shifted FDE bound must each fail verification. Output: [offline.log](offline.log).

## Operand content (2026-12-18)

The windows above are byte-equal outside relocation fields. An operand-content audit (tools/operand_audit_115.py: it compares the constants, strings, statics and panic locations behind each relocation with what node 115 loads) found three things the masked compare hides, all now fixed in the harness:

- Panic lines: node 115 reports the token lookup at l1/src/spot_meta.rs:119:33, the spot index at :590:25 and the decimals unwrap at :1206:57 (one helper inlined into both 0x3c479c0 and 0x3f10820). harness/l1/src/spot_meta.rs now puts those expressions on those lines and columns; the lines between are not recovered.
- The default perp user static at 0x64fda80 used by 0x4479470 is a LazyLock whose Once state is at +0x78, so the value is 15 words (the harness had 14).
- The overflowing subtraction in 0x4479470 reports l1/src/qtys/impl_ntl.rs:70:1 and the conversion l1/src/qtys/mod.rs:847:1 (macro-generated, not track_caller). The harness uses the qtys module shared with batches 6 and 7.

After the change all 5 windows pass the audit and the rebuild reproduces every committed body; the log is at the end of offline.log. Byte counts are unchanged.

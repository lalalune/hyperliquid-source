# RE-004: node 115 spot registration handler 0x55c4cc0 (partial)

- Component ID: `assets` (found while working orderbook part p03, issue 3915; spot-token code with l1/src/spot_meta.rs and
  l1/src/qtys/mod.rs locations)
- Target: Linux x86-64 `hl-node` 115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation (static byte comparison) for one window; names and meanings are inferences.
  No gate is requested. The window is not byte-identical.

# Result

| Target FDE | Size | Frame | Built | Built frame | Raw-equal B | Equal instr. (exact / regs masked / regs+stack masked) |
|---|---:|---|---:|---|---:|---|
| `0x55c4cc0..0x55c5524` (layout A) | 2148 | 0x1d8 | 2166 | 0x218 | 196 | 195 / 233 / 302 of 409 |

Registered as `extent-mismatch` (unmatched same-extent candidate) under `assets`. Numbers come from `record.py`; the
raw log is `offline.log`, with negative variants (codegen units 1/4/16, a zero-address binding, two other forms of the
non-zero price check, stand-ins that cannot unwind).

# Observed in 115

- Arguments: sret `Result<u64, Error>` (0x70 B, Ok niche 0x1a2), exchange (layout A of
  RE-004-node115-spot-deploy-genesis-55c2510: chain byte +0xb9a, sink +0xb9b, books +0x3ad8), `&Address`, a reference to
  two u64 token indices (copied as 16 bytes, passed by pointer), and a u64.
- The base token (first index) is looked up with `get().unwrap()` (token stride 0x158). If its spot list (Vec at +0x50,
  length +0x60) is non-empty, the deploy admission 0x55ba3c0 (RE-010-node115-deploy-admission) is called with
  `{limit: None, config: exchange +0x3a80 (None when the tag is 2), user, false, false}` and its error is returned.
- Otherwise: GOT 0x36c8430 (staking is_active_validator on exchange +0x3f08) or a zero user requires the token field
  `Option<Address>` at +0x142 to be None; any other user must equal it. Failure stores error tag 0xef.
- GOT 0x3c484f0 (spot registration) gets (spot meta +0x10, the 12-byte time, the two indices) and returns the spot index.
  Spot entry (stride 0x20, bounds-checked) words +0 and +8 are base and quote; quote byte +0x49 minus base byte +0x48 is checked
  for underflow and passed with the u64 argument and true to GOT 0x421e9d0. A conversion error or zero result pops the spot
  list and the base token spot list and returns tag 0x152 (the zero case builds tag 0x152 eagerly; the conversion error is
  dropped after the pops through 0x5630000).
- The book call 0x591e620 gets (books, spot, price). With an admission result (amount, token, special): transaction hash
  (0x421dc00 when the tx tag is 1), GOT 0x3bf4b00 (spot meta, user, token) or tag 0x18f, unless special store
  `(1, amount)` at exchange +0x3a80 when it is Some, debit via 0x3bfa910, `entry(token).or_default() += amount` on the
  L1Map at exchange +0x5b0 (0x4dc0cd0, 0x4da6840; overflow reported at l1/src/qtys/mod.rs:835:1 and saturated), then one
  recorded event (niche word 0x8000000000000013, token name String, amount over the power-of-ten table).
- Returns `Ok(spot)`.

# Inferred (not proven)

- RegisterSpot: the first spot of a token is free for a validator or the token deployer; later spots pay the deploy gas,
  which is burned; a fixed-price deploy configuration takes the paid amount. Names only.

# Not reproduced

- The non-zero price check: this build keeps the `Result` in memory and tests its tag again after the drop call;
  115 keeps the price in a register. Stack slots and the Input layout order differ (frame 0x218 vs 0x1d8).
- Callee bodies are stand-ins and are not compared.

# Reproduce

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-004-node115-spot-register-55c4cc0/record.py --out $TMPDIR/rg
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-004-node115-spot-register-55c4cc0/record.py --out $TMPDIR/rg --variants
python3 tools/run_tests.py --only tests/test_assets_spot_register_55c4cc0_115.py
(cd research/work-items/RE-004-node115-spot-register-55c4cc0 && sha256sum -c MANIFEST.sha256)
```

Toolchain `rustc 1.95.0 (59807616e 2026-04-14)`; dependencies from the committed Cargo.lock (offline). MIT.

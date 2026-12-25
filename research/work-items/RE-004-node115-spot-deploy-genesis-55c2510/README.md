# RE-004: node 115 spot deploy-genesis handlers 0x55c2510 and 0x55c2db0 (partial)

- Component ID: `assets` (found while working orderbook part p03, issue 3915; the code is l1/src/spot_meta.rs spot-token code)
- Target: Linux x86-64 `hl-node` 115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation (static byte comparison) for the two windows; names and meanings are inferences.
  No gate is requested. Neither window is byte-identical.

Both functions are matched since then: 0x55c2510 in `RE-004-node115-spot-deploy-genesis`, 0x55c2db0 in
`RE-004-node115-spot-deploy-genesis-55c2db0`. This packet keeps the earlier partial bodies as a record.

# Result

| Target FDE | Size | Frame | Built | Built frame | Raw-equal B | Equal instr. (exact / regs masked / regs+stack masked) |
|---|---:|---|---:|---|---:|---|
| `0x55c2510..0x55c2dac` (layout A) | 2204 | 0x298 | 2243 | 0x2a8 | 726 | 301 / 320 / 415 of 460 |
| `0x55c2db0..0x55c3676` (layout B) | 2246 | 0x208 | 2243 | 0x2a8 | 531 | 301 / 329 / 408 of 465 |

Both windows are registered as `extent-mismatch` (unmatched same-extent candidate) under `assets`. Numbers come from
`record.py`; the raw log is `offline.log`. Negative variants (other loop form, other string copy, other Error tag range,
another pair layout, stand-ins that cannot unwind, codegen units 1/4/16) are in the same log.
With l1 at 4 codegen units layout A improves (2211 B, 338 / 426 equal) while layout B gets worse (314 / 410); the
registered build keeps the recorded 256.

# Observed in 115

- Both functions have the same instruction sequence apart from exchange field offsets and stack slots:
  layout A uses totals `+0x968`, chain byte `+0xb9a`, event sink `+0xb9b`, genesis ledger `+0xd88`, spot books `+0x3ad8`;
  layout B uses `+0x14d8`, `+0x170a`, `+0x7c0`, `+0x18f8`, `+0x4648`. Both share tx context `+0x0`, time `+0x60`, spot meta `+0x80`.
- Arguments: sret result (0x70-byte `Result<(), Error>`, Ok niche 0x1a2), exchange, a byte, a token index, a `&str`, and a stack byte.
- The string is parsed inline as `u64` (std fast path for at most 16 digits); an error stores tag 0xbc and the
  `IntErrorKind` byte at +2.
- GOT callee 0x3bf5120 gets (spot meta, byte, token, parsed value, stack byte, &ledger) and returns a Result whose Ok payload
  is an L1Map of 20-byte keys to u64 (VecDeque of 32-byte pairs, or BTreeMap; the B-tree leaf has values at +8 and keys at +0x60)
  followed by a u64. An Err is copied out whole.
- GOT callee 0x421b2e0 returns a String from (token, spot meta +0x10).
- For each (user, wei): clone the String, divide `wei as f64` by the 256-entry power-of-ten table 0x7cab68 indexed by token byte
  +0x49 (token stride 0x158, `get(token).unwrap()` twice), build the event variant with niche word 0x8000000000000010 (String, f64),
  allocate `vec![user]`, copy the 12-byte time, compute the transaction hash (direct call 0x421dc00 when the tx tag is 1,
  else 32 zero bytes), move the 0xb0-byte event, call the recorder (GOT, 0x3fbb2a0), then `totals.entry(user).or_default()`
  (0x4ef4560, 0x4eff000, 0x582c250).
- If the trailing u64 is non-zero: for each u64 index in the Vec at token +0x50, index spot meta +0x10 (32-byte elements,
  bounds-checked) and, when element word +8 is zero, store the u64 at +0x108 of `books.get_mut(i).unwrap()` (stride 0x120).
- Unwind pads drop the L1Map (0x5643b50), the event (0x5631820), the user Vec and the iterator (0x5620de0).

# Inferred (not proven)

- This is the spot-deploy genesis step: the string is the max supply, the L1Map holds the genesis balances and the event
  records each user grant in display units. The trailing u64 and the book field are a price for the token spots; names only.
- The two copies are one source over two exchange types (macro or generic), like RE-004-node115-address-ntl-totals.

# Not reproduced

- Stack slot choice and block placement: 115 keeps the loop key in one slot shared by both iterator arms; this build copies it
  once more (frame 0x2a8 vs 0x298 / 0x208). The two targets differ in frame size themselves, so part of it is placement, not source.
- Callee bodies are stand-ins (`genesis_core`, `token_name`, `tx_hash`, `record`) and are not compared.

# Reproduce

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-004-node115-spot-deploy-genesis-55c2510/record.py --out $TMPDIR/gr
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-004-node115-spot-deploy-genesis-55c2510/record.py --out $TMPDIR/gr --variants
python3 tools/run_tests.py --only tests/test_assets_spot_deploy_genesis_55c2510_115.py
(cd research/work-items/RE-004-node115-spot-deploy-genesis-55c2510 && sha256sum -c MANIFEST.sha256)
```

Toolchain `rustc 1.95.0 (59807616e 2026-04-14)`; dependencies from the committed Cargo.lock (offline). MIT.

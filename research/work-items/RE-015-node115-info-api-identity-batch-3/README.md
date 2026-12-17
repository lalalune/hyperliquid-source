# RE-015 / #3921: which Rust source compiles to the position row builder at `0x514d080`?

- Component: `info-api`
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim: one complete FDE matches outside its relocation fields. No progress gate is requested.

| FDE | Source location | Bytes | Raw-equal | Relocation bytes | Other differences |
| --- | --- | ---: | ---: | ---: | ---: |
| `0x514d080..0x514d953` | `info_server/src/f_types/position.rs:63` | 2,259 | 2,071 | 188 | 0 |

`verify.py` also checks the linked destination of all 47 relocations, and that rebuilt symbols and
node addresses correspond one to one. An earlier source with matching bytes failed that test:
it used one power-of-ten table where the node has two (`0x91b7c0` for prices, `0x91ea50` for
sizes). Both size-decimal lookups share the node's only `perp_meta.rs:163:38` record, so they
come from one `l1` module; the recorded source has that shape.

## Observed behavior

- Notional is `mark * size`. A mark above `i64::MAX` or an overflowing product panics at line 63.
- Profit is notional minus the signed entry notional, and zero when size or entry is zero. It is
  guarded by a saturating overflow report that same-signed operands cannot reach.
- Entry price is `entry / |size|` scaled by `10^(6 - size decimals)`, and absent when entry is
  smaller than `|size|`.
- Leverage tag 1 uses `max(0, notional + raw_usd)` as margin, saturating after an overflow
  report. Other tags use `|notional| / leverage`.
- Return on equity is `profit * leverage / entry`; the product saturates without a report.
- Maximum leverage comes from the last tier at or below the notional, or the last tier overall
  when the product overflows or is at least `i64::MAX`. With no tier it is 50.
- The liquidation scan runs only when the source is the live state.

`src/info-api/src/position/row.rs` implements the value, margin and tier rules with boundary
tests. Entry price and the scan were already in `position.rs` and `position/caller.rs`.

## Inferred or unresolved

- Type, field and function names are inferred, as is the meaning of leverage tag 1 (isolated).
- Callees are stand-ins with the observed call and layout. Their bodies are not compared.
- Inlining depends on codegen-unit placement. `filler`, `bulk`, `drain`, `last_one` and
  `last_two` exist only to control it. They are not node code.
- `0x2c7fd80`, the filtered twin of this function, is not matched. Its best rebuild still differs
  in spill placement and register choice.

## Reproduce

Requires rustc 1.95.0 on Linux x86-64 and the locked crates
(`cargo +1.95.0 fetch --locked` in `harness/`). No captured code is executed.

```sh
(cd research/work-items/RE-015-node115-info-api-identity-batch-3 && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-015-node115-info-api-identity-batch-3/verify.py --rebuild --self-test
python3 -m unittest tests.test_info_api_identity_batch_3_115 -v
cargo +1.95.0 test --offline --locked --manifest-path src/info-api/Cargo.toml
```

`offline.log` holds the recorded output, including the nine rejected controls. The harness links
MIT/Apache-2.0 crates only.

Next question: which call boundary in `0x2c7fd80` spills the size before the zero test?

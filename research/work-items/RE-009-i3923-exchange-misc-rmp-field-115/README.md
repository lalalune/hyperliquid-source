# ExchangeMisc MessagePack field writer, two copies (#115, exchange state, #3923)

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The captured binary is read, never executed. From the abci-p02 part list.

## Result

`harness/` (rustc 1.95.0, opt-level 3, thin LTO, 16 codegen units, overflow checks; serde 1.0.228, rmp-serde 1.3.0,
rmp 0.8.14, chrono 0.4, tikv-jemallocator 0.6.0, offline and locked) builds
`<rmp_serde::encode::Compound as SerializeStruct>::serialize_field::<ExchangeMisc>` with the key `msc` folded in.
That one harness function has the length of both #115 FDEs `0x2ce9840..0x2ce9cbf` and `0x5675850..0x5675ccf`
(1,151 B each), and 1,027 of 1,027 bytes outside the 31 relocation fields are equal for each (`offline.log`).
`verify.py` (the verifier of RE-008-node115-abci-context-rmp, unchanged apart from its docstring) binds every
relocation field. Two new windows, 2,302 B, are claimed. Neither extent was registered on main at packet time.

## Observed

- Callers: `0x2ce9840` is called only from the Exchange writer `0x2c6bee0`; `0x5675850` from the AbciState writers
  `0x5480950` and `0x5481900` (second crate copy). Both write key `msc`, then a 12-entry map (named) or array
  (compact), chosen at run time from byte `+0xb` of the serializer.
- Field order, keys and offsets fixed by the code: `uta` +0x60 (L1Map, iterator built inline), `mou` +0x10,
  `sgd` Option<f64> +0x0, `sog` BucketGuard +0xb0, `tde` bool +0xf4, then through out-of-line helpers `tce` bool
  +0xf5, `i` +0xa0, `mtpt` +0xc8, `pmc` +0xe8, `sre` +0xd0, `vpv` L1Map +0x80, `aci` +0xc0. Names and types come from
  the ExchangeMisc visitors (RE-005-i3912-l1map-rmp-visitors-2 `misc.rs`).
- Layout: rustc places all 12 fields at these offsets only when `aci` is NonZeroU64 and BucketGuard's
  `bucket_millis` is NonZeroU64 (`last_bucket` first, as its writer `0x2c7dd90` writes it). With `aci: u64` or a
  plain-u64 BucketGuard, `sog`, `mtpt`, `sre` or `aci` move (harness `offsets()` output during development).
- L1Map is written as a sequence of (key, value) pairs: the #115 callee `0x2269110` starts with `write_array_len`
  and writes each entry as a 2-element array, so the harness L1Map uses `collect_seq`.

## Relocation bindings and limits

Per window, 19 or 18 fields bind to callees whose bodies are equal (recursively) or to equal data. 11 (copy 1) or 12
(copy 2) bind through the identified list in `targets.json`, each with its reason:

- rmp 0.8.14 `write_str`, `write_map_len`, `write_array_len`, `write_f64` and four rmp-serde field helpers: #115 bodies
  registered by other packets; the harness instances inline differently. No credit is taken for them here.
- `OracleUpdates::serialize` (`0x29a08e0`, `0x517ec20`): the harness `OracleUpdates` is a stand-in of the right size
  (0x50 B), not the node type. Its body is not compared.
- The L1Map `collect_seq` callees `0x2269110` (3,348 B) and `0x52b8430` (3,755 B) are unregistered and NOT compiled equal:
  the harness instance is 2,020 B. #115 keeps more entry serializers out of line (User tuple writers `0x2297f40`,
  `0x22962a0`, UtaKind `0x29ac1e0`). They are identified by their role at the `uta` call site only. Open.

Build devices, not claims about the node: `Other` gives the field writer a second caller with the same key, and gives the
bool, usize and NaiveDateTime field helpers more callers so they keep the key as an argument, as in #115; `Opts` gives
rmp `serialize_none` several users so it stays out of line; `OracleUpdates`, `User`, `CValidator` and `UtaKind` are
reduced stand-ins.

Ownership: the owner table (RE-001-node115-function-owners) puts both extents under the abci lead by caller. The code is
the derived Serialize of the exchange-state type ExchangeMisc, whose deserialize visitors are registered as
`exchange`, so the windows are registered as `exchange`.

## Replay

```sh
python3 -B research/work-items/RE-009-i3923-exchange-misc-rmp-field-115/verify.py
python3 -B research/work-items/RE-009-i3923-exchange-misc-rmp-field-115/verify.py --two-builds
python3 tools/run_tests.py --only tests/test_exchange_misc_rmp_field_115.py
```

The build needs the crates above in the local cargo registry (`cargo fetch` in `harness/` once). No gate changes.

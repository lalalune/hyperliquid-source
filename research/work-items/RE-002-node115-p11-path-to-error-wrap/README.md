# RE-002 #11389 · serde_path_to_error `Wrap` visitors and the tagged-content map visitor (vendored-crates part 11)

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component foundation, dependency vendored-crates (serde 1.0.229, serde_path_to_error 0.1.17). Partial: five functions
of the `serde_path_to_error` + serde_json reader that #115 uses for `NodeInfoRequest` (info-api).

## Result

**5 functions, 1,984 bytes match** outside relocation fields (1,765 bytes raw-equal), from 5 compiled bodies. Two clean
builds give the same bodies. All five are new windows; the 12 windows of the source harness stay with
[RE-002-node115-vendored-p05-content-rows](../RE-002-node115-vendored-p05-content-rows/) and are excluded here.

| ELF start | Bytes | Raw-equal | Function |
|---|---:|---:|---|
| 0x1fb0d00 | 1,279 | 1,159 | `<serde::private::de::content::TaggedContentVisitor<T> as Visitor>::visit_map` |
| 0x2692620 | 139 | 116 | `<serde_path_to_error::wrap::Wrap<X> as Visitor>::visit_f64` (default, invalid_type) |
| 0x26926b0 | 138 | 115 | `<serde_path_to_error::wrap::Wrap<X> as Visitor>::visit_i64` (default, invalid_type) |
| 0x26927c0 | 138 | 115 | `<serde_path_to_error::wrap::Wrap<X> as Visitor>::visit_u64` (default, invalid_type) |
| 0x26ec5e0 | 290 | 260 | `<serde_path_to_error::de::MapAccess<X> as MapAccess>::next_key_seed` |

Raw numbers are in [offline.log](offline.log); records are in [census.json](census.json), bodies in `bodies.bin`.

## Source

The harness is a copy of the p05 content-rows harness (`src`, `u`, `jem`, `vendor`, `Cargo.lock` unchanged). One change
in `Cargo.toml`:

```toml
[profile.release.package.serde_path_to_error]
codegen-units = 1
```

`census.py` is the p05 selector with the window prefix of this packet and no first-party records.

## Observed, inferred, unknown

* Observed: the #115 `Track::trigger_impl` is out of line at 0x5c5ea20 (1,512 B, registered by
  RE-002-node115-json-error-path-link) and the `Wrap` visitors call it through the GOT. In the p05 build
  (serde_path_to_error at 32 units) `Path::from_chain` (its only caller is `trigger_impl`) lands in another unit,
  stays out of line (1,033 B), `trigger_impl` is small enough to be imported and inlined, and the `Wrap` visitors are
  323 B. With the crate in one unit `from_chain` is inlined into `trigger_impl` (1,512 B, as in #115) and the visitors
  are the #115 bodies. The control build in offline.log gives 0 of these windows.
* Observed: the `Wrap` delegate is `TaggedContentVisitor` (its `Expected` vtable at 0x642af18 writes the `expecting`
  string at offset 0x10); the error variant of the result is tag 0x16 (`Content` has 22 variants).
* Inferred: the one-unit setting is a build device that puts `from_chain` and `trigger_impl` in one module, as in
  the target. Whether #115 built this crate with one codegen unit is not established.
* Unknown: `Wrap::visit_str` 0x2692590 (140 B; probe 143 B, the probe keeps `mov rax, rbx` because `visit_str` and
  `visit_borrowed_str` are merged as aliases), `serde_path_to_error::deserialize` 0x2692440 (333 B; probe 329 B) and
  `Deserializer<D>::deserialize_any` 0x26f8c40 (3,042 B; probe 2,265 B) are not matched.

## Reproduce

```sh
bash research/work-items/RE-002-node115-p11-path-to-error-wrap/build.sh work/pw1
bash research/work-items/RE-002-node115-p11-path-to-error-wrap/build.sh work/pw2
python3 research/work-items/RE-002-node115-p11-path-to-error-wrap/census.py --write work/pw1 work/pw2
python3 research/work-items/RE-002-node115-p11-path-to-error-wrap/census.py
python3 tools/run_tests.py --only tests/test_p11_path_to_error_wrap_115.py
```

New text and the Cargo.toml change are MIT; the copied harness keeps the licence of its source packet.

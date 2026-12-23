# RE-002 p01 · http 0.2.12 request::Builder::header::<&str, &String> (library code)

Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. MIT. No gate change. Published-crate
function (`dependency: vendored-crates`, `vendored-crates:http`), not first-party credit. Issue #11389.

## Result

One function on the vendored-crates-p01 list equals one compiled http 0.2.12 body outside relocation fields
(`verify.py`, [records.json](records.json)):

| Address | Bytes | Function |
| --- | ---: | --- |
| 0x14db310..0x14db5b7 | 679 | `http::request::Builder::header::<&str, &String>` |

Registered as one new window, 679 bytes, in
[vendored-crates-p01-http-builder-header-string.json](../../byte-windows/vendored-crates-p01-http-builder-header-string.json).
The extent was not registered before (`overlaps.py` prints nothing, see [offline.log](offline.log)).
Of the 17 relocation fields, 10 resolve equal in the target (`HeaderName::from_bytes`, `HeaderMap::try_append2` 0x14da5e0,
`drop_in_place::<request::Parts>` 0x14d4e30 three times, the `bytes` promotable vtables, the error constant, `raw_vec::handle_error`,
`panic_in_cleanup`) and 7 stay open (imports: `memcpy` five times, `_rjem_malloc`, `_Unwind_Resume`).

## Observations in #115

- 0x14db310 has two direct callers, 0x15851b2 (in 0x1585050) and 0x15a09f8 (in 0x15a0890), both unregistered first-party bodies.
- The value argument arrives in one register (r8) and is read at +8 (pointer) and +16 (length): a `&String`. The key is a
  `&str` in rdx/rcx, passed to `HeaderName::from_bytes`. The body then checks each value byte (tab, or 0x20..0x7e except 0x7f)
  and copies it into a `Bytes`, as `HeaderValue: TryFrom<&String>` does.
- The registered sibling 0x14db060 (675 B, `RE-002-node115-rust-vendor-wave5-census`) is the `<&str, &str>` instance.

## Harness

`src/`, `Cargo.toml` and `Cargo.lock` are the `w5_http_h2_tokio_rpc` harness of
[RE-002-node115-rust-vendor-wave5-census](../RE-002-node115-rust-vendor-wave5-census/README.md) (http 0.2.12, hyper 0.14.29,
tokio 1.54.1, tikv-jemallocator 0.6.0, rustc 1.95.0, release, ThinLTO, overflow checks) with two changes, both shown by `diff`
in offline.log: one added `.header("authorization", &auth)` call with a `String` value in the async main, and
`codegen-units = 32` in the release profile. `build.sh`, `extract.py`, `link.py`, `target.py` and `verify.py` come from
[RE-002-i3929-p01-alloy-primitives-bloom-hex](../RE-002-i3929-p01-alloy-primitives-bloom-hex/README.md); `verify.py` only skips the
data-swap control when all data references of the body have equal bytes (true here).

The codegen-unit count is a build device, not a claim about how #115 was built. With the default 16 units the added caller puts both
`Builder::header` instances into one larger merged unit, and LLVM schedules one pair at +0x127 the other way round
(`lea` before `mov $0x1,%r12d`; #115 has `mov` first). That build has no match (negative control 1 in offline.log: `code 0`).
A sweep outside this packet gave the #115 order for 4, 12, 20, 24, 32 and 64 units and the swapped order for 8 and 16.
The unmodified wave5 harness has no `<&str, &String>` instance at all (negative control 2).

## Reproduce

```
sh research/work-items/RE-002-i3929-p01-http-builder-header-string/build.sh "$TMPDIR/b"
mkdir "$TMPDIR/out"
PYTHONPATH=research/work-items/RE-002-i3929-p01-http-builder-header-string python3 -B research/work-items/RE-002-i3929-p01-http-builder-header-string/extract.py "$TMPDIR/b/target/release/deps/w5_http_h2_tokio_rpc-*.rcgu.o" "$TMPDIR/out" 0x14db310
python3 -B research/work-items/RE-002-i3929-p01-http-builder-header-string/verify.py
```

`verify.py` needs only the committed objects and the target. The build needs the crates.io registry (`cargo vendor`).

# RE-002 p13 · http 0.2.12 request::Builder::uri::<String> (library code)

Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. MIT. No gate change. Published-crate
function (`dependency: vendored-crates`, `vendored-crates:http`), not first-party credit. Issue #11389.

## Result

One function on the vendored-crates-p13 list equals one compiled http 0.2.12 body outside relocation fields
(`verify.py`, [records.json](records.json), [offline.log](offline.log)):

| Address | Bytes | Function |
| --- | ---: | --- |
| 0x2acbe70..0x2acc1bd | 845 | `http::request::Builder::uri::<String>` |

Registered as one new window, 845 bytes, `node115-vc13-httpuri-2acbe70` in
[dep-vendored-crates-p13.json](../../byte-windows/dep-vendored-crates-p13.json) by `register.py`.
The extent was not registered before (`overlaps.py` prints no overlap). Of the 19 relocation fields, 12 resolve equal in
the target and 7 stay open (imports such as `memcpy`, `_rjem_sdallocx`, `_Unwind_Resume`); records.json lists each one.

## Observations in #115

- 0x2acbe70 has two direct callers, 0x2ae8d45 (in 0x2ae7fd0, 12,064 B) and 0x2cb4545 (in 0x2cb37d0, 11,553 B), both
  unregistered first-party bodies. At 0x2ae8d45 the argument is a `String` just produced by `alloc::fmt::format`;
  the result goes straight into the registered `Builder::header::<&str, &str>` 0x2acc1c0 with a 12-byte name and a
  16-byte value.
- The body moves the 0xe0-byte `Result<request::Parts, http::Error>` (tag 3 = Err), turns the `String` into
  `Bytes` (promotable even/odd vtables, or a boxed `Shared` when capacity differs from length), calls
  `Uri::from_shared` (registered 0x2e4f160) and on success drops the old `Uri` (registered 0x2aae2f0); on error it
  drops the `Parts` (0x2aafcc0) and returns `Err`.

## Harness

`src/`, `Cargo.toml`, `Cargo.lock`, `build.sh`, `extract.py`, `link.py`, `target.py` and `verify.py` are those of
[RE-002-i3929-p01-http-builder-header-string](../RE-002-i3929-p01-http-builder-header-string/README.md) (http 0.2.12,
hyper 0.14.29, tokio 1.54.1, tikv-jemallocator 0.6.0, rustc 1.95.0, release, ThinLTO, overflow checks, 32 codegen units)
with one change, shown by `diff` in offline.log: an added
`hyper::Request::builder().method("POST").uri(url).header("content-type", "application/json")` request with a
`String` from `format!`, inside the existing async block of the harness.

The codegen-unit count is a build device, not a claim about how #115 was built. A smaller harness (a library module with
the same call in short non-async functions) inlined `Builder::uri` into its callers at 16 and 256 units, so it had no
out-of-line instance; that build is not committed.

Negative control (offline.log): the unmodified p01 harness has no `Builder::uri::<String>` instance.

## Reproduce

```
sh research/work-items/RE-002-node115-part-vendored-crates-13-http-builder-uri/build.sh "$TMPDIR/b"
mkdir "$TMPDIR/out"
PYTHONPATH=research/work-items/RE-002-node115-part-vendored-crates-13-http-builder-uri python3 -B research/work-items/RE-002-node115-part-vendored-crates-13-http-builder-uri/extract.py "$TMPDIR/b/target/release/deps/w5_http_h2_tokio_rpc-*.rcgu.o" "$TMPDIR/out" 0x2acbe70
python3 -B research/work-items/RE-002-node115-part-vendored-crates-13-http-builder-uri/verify.py
python3 -B research/work-items/RE-002-node115-part-vendored-crates-13-http-builder-uri/register.py
```

`verify.py` needs only the committed objects and the target. The build needs the crates.io registry (`cargo vendor`).

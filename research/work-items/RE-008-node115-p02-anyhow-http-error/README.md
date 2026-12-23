# RE-008 · p02: anyhow::Error::construct::<http::Error> in the eth_sendRawTransaction forwarder

Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. MIT. No gate change.
Published-crate code (anyhow 1.0.86, http 0.2.12): registered with component `evm-rpc` and
`dependency: vendored-crates`, not first-party credit.

## Result

Observation: the 160-byte FDE 0x16d4860..0x16d4900 equals `<anyhow::Error>::construct::<http::error::Error>`
compiled from the harness here outside its relocation fields (137 raw-equal bytes). One new window,
160 bytes, in [dep-vendored-crates-06.json](../../byte-windows/dep-vendored-crates-06.json); the extent
was not registered before.

How E was identified (observation, [census.py](census.py) `vtable_check`): the function stores the
ErrorImpl vtable 0x640a530. Its object_ref entry 0x16d44d0 returns the `dyn Error` vtable 0x640a100,
whose Debug and Display entries are 0x2e50480 and 0x2e505e0, registered as
`<http::error::Error as Debug>::fmt` and `<http::error::Error as Display>::fmt` (http 0.2.12).
The same check rejects 0x14cbfc0, the 160-byte construct this FDE was earlier listed as a twin of
(its vtable leads to 0x15e7ae0 / 0x15e7b20), and that function also differs from the harness in 122
non-relocation bytes.

The only caller is the 45-byte `<anyhow::Error as From<http::Error>>::from` at 0x16d4ae0, which the
harness also reproduces outside relocations ([fncmp.py](fncmp.py) row in [offline.log](offline.log)).
That extent is already registered as `node115-fde-deptwin-16d4ae0` with the label
"anyhow 1.0.86 conversion from secp256k1::Error" and component action-wire. Its bytes are right but
the label names the wrong error type: it converts http::Error, and it is called from the
eth_sendRawTransaction forwarder 0x17480e0 (evm_rpc/src/evm_write_forwarder.rs). Not changed here,
because RE-001-node115-foundation-fde-twins and its test own that row; it should be relabelled there.
The owners table (RE-001-node115-function-owners) derives `crate:secp256k1` for both extents from that
label.

Inference: the forwarder builds its upstream request with `http::Request::builder()...body(..)?`
into an `anyhow::Result`; that is the shape the harness uses. Not checked: which builder calls it makes.

## Harness

[harness/src/main.rs](harness/src/main.rs): one never-inlined function that builds an
`http::Request` with `?` into `anyhow::Result`. Release profile, opt-level 3, overflow checks,
thin LTO, 16 codegen units, tikv-jemallocator 0.6.0, rustc 1.95.0, v0 mangling.

## Reproduce

From the repository root, on Linux x86-64 with rustc 1.95.0 and the crates in the lock:

```
d=research/work-items/RE-008-node115-p02-anyhow-http-error
(cd $d && sha256sum -c MANIFEST.sha256)
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=NEW_DIR RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" cargo +1.95.0 build --release --locked --manifest-path $d/harness/Cargo.toml
python3 $d/census.py --verify --rebuild NEW_DIR/release/deps
python3 $d/fncmp.py NEW_DIR/release/deps anyhow 0x16d4860:160 0x16d4ae0:45 0x14cbfc0:160
```

`census.py --verify` without `--rebuild` needs no build. Commands and outputs, including the negative
controls (one flipped body byte; the vtable check on 0x14cbfc0): [offline.log](offline.log).
Test: [tests/test_p02_anyhow_http_error_115.py](../../../tests/test_p02_anyhow_http_error_115.py).

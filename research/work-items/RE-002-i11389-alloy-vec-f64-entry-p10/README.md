# serde_json Vec<f64> map-entry writer into jsonrpsee's BoundedWriter (0x25a0a10) in node #115

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Issue 11389 (vendored crates; the function
is on part list p11, done by worker p10).

## Result

One function of node #115 equals a compiled function of this build at the same length, outside relocation fields,
and every relocation field resolves to the equal target reference (`records.json`, `offline.log`):

| target | bytes | function | relocation fields |
|---|---:|---|---:|
| `0x25a0a10` | 570 | `<serde_json::ser::Compound<&mut BoundedWriter, CompactFormatter> as SerializeMap>::serialize_entry::<str, Vec<f64>>` | 24, all equal |

The callees and data it reaches are: `BoundedWriter::write_all` 0x22f2f70, serde_json `format_escaped_str` 0x25bf160,
the GOT slots of `serde_json::Error::io` (0x5c54780) and `<f64 as zmij::private::Sealed>::write_to_zmij_buffer`
(0x5d0e4c0, registered window of zmij 1.0.23), `core::panicking::panic` (0x1680e60), the one-byte JSON punctuation
strings, `null` (0x459f48), the `unreachable!()` message and its serde_json `Location`.
`verify.py` checks each field by placing the compiled callees (and data) at the target addresses where their bodies
are equal. That is a body match with checked references, not a link.
In #115 the function's two callers are `FeeHistory::serialize` 0x22e0850 (gasUsedRatio and blobGasUsedRatio),
registered by RE-002-node115-alloy-rpc-transaction-serialize.

## Build

The harness of RE-002-node115-alloy-rpc-transaction-serialize, unchanged (src/, Cargo.lock, build.sh, extract.py,
link.py, target.py, verify.py are byte copies), with one addition in Cargo.toml:

    [profile.release.package.zmij]
    codegen-units = 1

Without it, zmij's `write::<f64>` (945 bytes) and the 5-byte `write_to_zmij_buffer` wrapper land in different
units, ThinLTO inlines the wrapper into this writer, and the build calls `zmij::write::<f64>` directly (`e8`, 5 bytes)
where #115 calls `write_to_zmij_buffer` through the GOT (`ff 15`, 6 bytes). The instructions are otherwise the same,
and an alignment nop absorbs the byte (569 against 570 bytes). The same cause and setting were found for zmij in
RE-002-node115-json-nested-l1map-seq. The control build in `offline.log` (the unchanged harness) gives no
equal function.

## Attribution

Upstream code (serde_json 1.0.152 generic over jsonrpsee-core 0.26.1's BoundedWriter, value type alloy FeeHistory's
`Vec<f64>`), registered under component foundation with dependency vendored-crates
(`vendored-crates:serde_json`). No first-party credit.

## Reproduce (repository root, Linux x86-64, Rust 1.95.0)

    P=research/work-items/RE-002-i11389-alloy-vec-f64-entry-p10
    (cd $P && sha256sum -c MANIFEST.sha256)
    sh $P/build.sh NEW_DIRECTORY
    PYTHONPATH=$P python3 $P/extract.py "NEW_DIRECTORY/target/release/deps/evm_rpc_api-*.rcgu.o" OUT $(cat $P/addresses.txt)
    python3 $P/verify.py
    python3 tools/run_tests.py --only tests/test_alloy_vec_f64_entry_115.py

Two builds in different directories gave identical `objects.bin` and `objects.json` (hashes in `offline.log`).
`verify.py` needs no build. Its two controls (one code byte changed; an equal callee reference repointed at a data
object) each lose the function.

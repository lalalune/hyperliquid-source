# RE-011 #3922 · RPC router JSON probes: serde_json::from_str instances (serde_json library code)

Component evm-rpc (research allocation), dependency `vendored-crates` (serde_json 1.0.152). Linux x86-64 hl-node
#115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT. No gate change. These are published-crate generic instances, not first-party evm-rpc code.

## Question

The [evm-rpc function inventory](../RE-011-i3922-evm-rpc-function-inventory/README.md) counts three
Location-free callees of the RPC router functions 0x2e38640 / 0x2e3cb60 as private evm-rpc callees (set C):
0x1d78040, 0x1d782c0 and 0x1d78580. What are they?

## Result

Observation: two of them equal serde_json generic instances outside their relocation fields
([verify.py](verify.py), [records.json](records.json)):

| Address | Bytes | Function | Caller |
| --- | ---: | --- | --- |
| 0x1d78040..0x1d78143 | 259 | `serde_json::from_str::<serde::de::IgnoredAny>` | 0x2e38640 |
| 0x1d78580..0x1d786ce | 334 | `serde_json::from_str::<Vec<&serde_json::value::RawValue>>` | 0x2e3cb60 |

Both build the 5-word `StrRead` (slice, index, raw-buffering start, data) on the stack, so they are
`from_str`, not `from_slice` (our `from_slice` instance of the second is the same size with 109 other bytes).
The call from 0x1d78040 resolves to 0x1d75560, which equals our `Deserializer<StrRead>::ignore_value` and is
already registered. The calls to `peek_error` (0x1d75420) and `deserialize_seq` (0x1e2e1e0, registered from
a serde_json 1.0.154 build) resolve to function starts whose bytes differ from this build (`differs`); they are
not claimed here. Two new windows, 593 bytes, in
[evm-rpc-json-from-str.json](../../byte-windows/evm-rpc-json-from-str.json) with `dependency: vendored-crates`.
Neither extent was registered before.

The third, 0x1d782c0 (336 B), is `from_str::<jsonrpsee_types::InvalidRequest>` by its callee 0x1f91a70, but it
is not matched: see the lead at the end of [offline.log](offline.log).

Inference: the router probes a request body the way jsonrpsee-server does (a batch as `Vec<&RawValue>`, an
invalid request for its id); the `IgnoredAny` probe checks that a body is valid JSON. The router code itself
(B rows) is not compared here.

## Harness

[src/main.rs](src/main.rs) takes both instances as function pointers, which keeps `from_str` out of line with
`from_trait` inlined into it, as in #115 (called directly from a small function, `from_str` is inlined and
`from_trait` stays out of line). serde 1.0.229, serde_json 1.0.152 with `raw_value` and `unbounded_depth`,
tikv-jemallocator 0.6.0, release profile with opt-level 3, overflow checks, thin LTO, 16 codegen units,
rustc 1.95.0, v0 mangling. Extractor, linker and verifier as in the
[url query drop packet](../RE-011-i3922-evm-rpc-url-query-drop/README.md).

## Reproduce

From the repository root, on Linux x86-64 with rustc 1.95.0 and the crates in the lock:

```
d=research/work-items/RE-011-i3922-evm-rpc-json-from-str
(cd $d && sha256sum -c MANIFEST.sha256)
sh $d/build.sh NEW_DIRECTORY
mkdir OUT
PYTHONPATH=$d python3 -B $d/extract.py 'NEW_DIRECTORY/target/release/deps/evm_rpc_json-*.rcgu.o' OUT $(cat $d/addresses.txt)
cmp OUT/objects.bin $d/objects.bin
python3 -B $d/verify.py
```

`verify.py` needs no build. Two builds in different directories gave identical objects.bin and objects.json.

## Evidence

- Relocations: 12 fields; 1 equal (ignore_value), 3 differs (callee starts, bodies not equal to this build), 8 open
  (`_rjem_sdallocx`, `_Unwind_Resume`).
- Commands and outputs: [offline.log](offline.log).
- Test: [tests/test_evm_rpc_i3922_json_from_str_115.py](../../../tests/test_evm_rpc_i3922_json_from_str_115.py).

## Limits

- Only 0x1d78040 and 0x1d78580 are claimed.
- The inventory denominator counts both in set C until it is rerun.

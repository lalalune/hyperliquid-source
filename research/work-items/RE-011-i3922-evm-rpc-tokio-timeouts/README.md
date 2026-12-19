# RE-011 #3922 · tokio::time::timeout instances in the forwarder and the permit wait (tokio library code)

Component evm-rpc (research allocation), dependency `vendored-crates` (tokio 1.53.1). Linux x86-64 hl-node
#115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT. No gate change. These are published-crate generic instances, not first-party evm-rpc code.

## Question

The [evm-rpc function inventory](../RE-011-i3922-evm-rpc-function-inventory/README.md) counts Location-free
callees of the eth_sendRawTransaction forwarder 0x17480e0 (0x16f6a00, 0x16f6bc0) and of the expensive-call
permit wait 0x2a04070 (0x2b13e50) as private evm-rpc callees (set C). All three call `Timespec::now`, add a
duration with overflow checks and build a `Sleep` with the current runtime handle. What are they?

## Result

Observation: two equal `tokio::time::timeout::<F>` (tokio 1.53.1, the version RE-002 versions.tsv fits)
outside their relocation fields ([verify.py](verify.py), [records.json](records.json)):

| Address | Bytes | F | Caller |
| --- | ---: | --- | --- |
| 0x16f6bc0..0x16f6d6a | 426 | a 16-byte boxed future (`Pin<Box<dyn Future + Send>>` layout) | 0x17480e0 |
| 0x2b13e50..0x2b14007 | 439 | the `Semaphore::acquire_owned` future (88 bytes) | 0x2a04070 |

16 of the 20 relocation fields resolve to equal code or data in #115: `Timespec::now` 0x5c842e0,
`Sleep::far_future`, the time-driver panic message, `Option::expect_failed`, the handle drop 0x5cf1ce0,
`panic_in_cleanup`, and the drops of F (0x16f3f50 for the boxed future, 0x2ac92d0 for the acquire_owned
future). `Handle::current` resolves to 0x5cf2b50 whose body differs from this build (`differs`, not claimed);
`_Unwind_Resume` is an import (open). Two new windows, 865 bytes, in
[evm-rpc-tokio-timeouts.json](../../byte-windows/evm-rpc-tokio-timeouts.json) with `dependency: vendored-crates`.
Neither extent was registered before.

Not determined: the concrete type of the boxed future at 0x16f6bc0 (only its layout and drop are fixed by the
match; 0x16f3f50 is registered under the label of another equal `Box<dyn ...>` drop). The third instance,
0x16f6a00 (448 B, a 128-byte future), is not matched: see the lead at the end of [offline.log](offline.log).

## Harness

[src/main.rs](src/main.rs) takes `tokio::time::timeout::<F>` as a function pointer for both futures, which keeps
the instance out of line as in #115. tokio 1.53.1 (features full), tikv-jemallocator 0.6.0, release profile
with opt-level 3, overflow checks, thin LTO, 16 codegen units, rustc 1.95.0, v0 mangling. Extractor, linker and
verifier as in the [url query drop packet](../RE-011-i3922-evm-rpc-url-query-drop/README.md).

## Reproduce

From the repository root, on Linux x86-64 with rustc 1.95.0 and the crates in the lock:

```
d=research/work-items/RE-011-i3922-evm-rpc-tokio-timeouts
(cd $d && sha256sum -c MANIFEST.sha256)
sh $d/build.sh NEW_DIRECTORY
mkdir OUT
PYTHONPATH=$d python3 -B $d/extract.py 'NEW_DIRECTORY/target/release/deps/evm_rpc_tk-*.rcgu.o' OUT $(cat $d/addresses.txt)
cmp OUT/objects.bin $d/objects.bin
python3 -B $d/verify.py
```

`verify.py` needs no build. Two builds in different directories gave identical objects.bin and objects.json.

## Evidence

- Commands and outputs: [offline.log](offline.log).
- Test: [tests/test_evm_rpc_i3922_tokio_timeouts_115.py](../../../tests/test_evm_rpc_i3922_tokio_timeouts_115.py).

## Limits

- Only 0x16f6bc0 and 0x2b13e50 are claimed.
- The inventory denominator counts both in set C until it is rerun.

# RE-011 #3922 · Debug formatting of jsonrpsee's RegisterMethodError in the evm-rpc router (jsonrpsee-core library code)

Component evm-rpc (research allocation), dependency `vendored-crates` (jsonrpsee-core 0.26.1). Linux x86-64
hl-node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT. No gate change. This is a published-crate function, not first-party evm-rpc code.

## Question

0x2e370c0 (360 B) is a C row (private callee) of the evm-rpc function inventory: its only referrer is a
vtable used by the router 0x2e375a0. It writes one of the strings `AlreadyRegistered` (17 B),
`SubscriptionNameConflict` (24 B) or `MethodNotFound` (14 B) chosen by the discriminant at offset 0, then a
tuple field through `<str as Debug>::fmt` (GOT 0x64df700) with the `(`, `(\n`, `,\n`, `)` pieces and the
PadAdapter vtable 0x64078f8 for `{:#?}`. What is it?

## Result

Observation: `<jsonrpsee_core::error::RegisterMethodError as core::fmt::Debug>::fmt`, the derived Debug of
`enum RegisterMethodError { AlreadyRegistered(String), SubscriptionNameConflict(String), MethodNotFound(String) }`
(jsonrpsee-core 0.26.1, src/error.rs:78), is equal to 0x2e370c0..0x2e37228, and all 10 of its relocations resolve
to the same #115 targets (three variant names, five punctuation strings, `<str as Debug>::fmt` and the PadAdapter
vtable) ([verify.py](verify.py), [records.json](records.json), [offline.log](offline.log)).

| Address | Bytes | Relocations |
| --- | ---: | --- |
| 0x2e370c0..0x2e37228 | 360 | 10 of 10 equal |

One new window, 360 bytes, in [evm-rpc-register-error.json](../../byte-windows/evm-rpc-register-error.json) with
`dependency: vendored-crates` (`vendored-crates:jsonrpsee_core`). The extent was not registered before. The three
controls (one call reference moved by eight bytes, one code byte changed, two data references swapped) each lose
the function. Inference, not checked: the router reaches it through `unwrap`/`expect` on a method registration
result (the vtable is the `&dyn Debug` passed to `unwrap_failed`).

## Build device (stated, not a claim about the node)

The harness binary crate uses `[profile.release.package.evm_rpc_rmd] codegen-units = 1`. With the default 16
units (negative control BUILD_A in offline.log) the function is 361 B: `<&String as Debug>::fmt` (20 B) lands in
another unit, is not inlined, and the field is passed as `&&String`. In #115 that shim is inlined and the field
goes as ptr,len straight to `<str as Debug>::fmt`. One unit puts the shim beside the Debug impl. This is a harness
device of the same kind as the extra callers in the shared findings; it says nothing about the node's unit count.

## Harness

[src/main.rs](src/main.rs) builds each variant behind `black_box` and calls `unwrap`/`unwrap_err` and `{:?}`.
Dependencies and lock are those of the [server-macro packet](../RE-011-i3922-evm-rpc-server-macro/README.md)
(jsonrpsee 0.26.1 server+macros, tikv-jemallocator 0.6.0, serde_json 1.0.152 ...), release profile with opt-level 3,
overflow checks, thin LTO, 16 codegen units for dependencies, rustc 1.95.0, v0 mangling. Extractor, linker and
verifier as in the [tokio timeouts packet](../RE-011-i3922-evm-rpc-tokio-timeouts/README.md). The program is only
compiled, never run.

## Reproduce

From the repository root, on Linux x86-64 with rustc 1.95.0 and the crates in the lock:

```
d=research/work-items/RE-011-i3922-evm-rpc-register-error-debug
(cd $d && sha256sum -c MANIFEST.sha256)
python3 -B $d/verify.py
sh $d/build.sh NEW_DIRECTORY
PYTHONPATH=$d python3 -B $d/extract.py 'NEW_DIRECTORY/target/release/deps/evm_rpc_rmd-*.rcgu.o' OUT $(cat $d/addresses.txt)
cmp OUT/objects.bin $d/objects.bin
```

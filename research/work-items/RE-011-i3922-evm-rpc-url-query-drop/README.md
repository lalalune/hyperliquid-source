# RE-011 #3922 · eth_sendRawTransaction forwarder: url query serializer drop (url library code)

Component evm-rpc (research allocation), dependency `vendored-crates` (url 2.5.4). Linux x86-64 hl-node #115,
`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT. No gate change. This is published-crate drop glue, not first-party evm-rpc code.

## Question

The [evm-rpc function inventory](../RE-011-i3922-evm-rpc-function-inventory/README.md) counts the
Location-free 101-byte callee 0x174ed40 of the eth_sendRawTransaction forwarder 0x17480e0 as a private
evm-rpc callee (set C). What is it?

## Result

Observation: 0x174ed40..0x174eda5 equals `core::ptr::drop_in_place::<form_urlencoded::Serializer<url::UrlQuery>>`
compiled from url 2.5.4 (the version RE-002 versions.tsv fits) outside its two relocation fields
([verify.py](verify.py), [records.json](records.json)). The pc32 call resolves to 0x5d02200, which equals our
`Url::restore_already_parsed_fragment` and is already registered (`node115-url-text-5d02200`, foundation).
The other field is the GOT slot of `_rjem_sdallocx` (open: the object-level linker does not place imports).

One new window, 101 bytes, in [evm-rpc-url-query.json](../../byte-windows/evm-rpc-url-query.json) with
`dependency: vendored-crates`. The extent was not registered before.

Inference: the forwarder builds its upstream URL with `Url::query_pairs_mut()`; that is the only way a
`Serializer<UrlQuery>` is made. Not checked here: which query pairs it appends.

## Harness

[src/main.rs](src/main.rs) is a small binary that keeps a `query_pairs_mut()` serializer alive across
several exits so that rustc emits the drop out of line (with one exit it is inlined). Release profile,
opt-level 3, overflow checks, thin LTO, 16 codegen units, tikv-jemallocator 0.6.0, rustc 1.95.0, v0
mangling. The extractor, linker and verifier are those of the
[bloom-filter packet](../RE-011-i3922-evm-rpc-log-bloom-filters/README.md); verify.py gains a control that
moves one call reference by eight bytes, and runs the panic-Location controls only when a matched function
references a Location (this one does not).

## Reproduce

From the repository root, on Linux x86-64 with rustc 1.95.0 and the crates in the lock:

```
d=research/work-items/RE-011-i3922-evm-rpc-url-query-drop
(cd $d && sha256sum -c MANIFEST.sha256)
sh $d/build.sh NEW_DIRECTORY
mkdir OUT
PYTHONPATH=$d python3 -B $d/extract.py 'NEW_DIRECTORY/target/release/deps/evm_rpc_url-*.rcgu.o' OUT $(cat $d/addresses.txt)
cmp OUT/objects.bin $d/objects.bin
python3 -B $d/verify.py
```

`verify.py` needs no build. Two builds in different directories gave identical objects.bin and objects.json.

## Evidence

- Commands and outputs, including the negative control (`drop_in_place::<url::UrlQuery>` alone is 92 bytes):
  [offline.log](offline.log).
- Test: [tests/test_evm_rpc_i3922_url_query_drop_115.py](../../../tests/test_evm_rpc_i3922_url_query_drop_115.py).

## Limits

- Only 0x174ed40 is claimed. The rest of objects.bin is code and data the build produced around it.
- The inventory denominator still counts 0x174ed40 in set C until it is rerun; with a dependency window,
  a rerun drops it from C.

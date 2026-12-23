# RE-011 #3922 · rustc-hash FxBuildHasher::hash_one::<&str> at 0x2f1b310 (library code, raw-equal)

Component evm-rpc (research allocation), dependency `vendored-crates` (rustc-hash). Linux x86-64 hl-node
#115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT. No gate change. This is a published-crate generic instance, not first-party evm-rpc code.

## Question

0x2f1b310 (352 B) was a C row of the [evm-rpc function inventory](../RE-011-i3922-evm-rpc-function-inventory/README.md):
its only caller is the evm-rpc router 0x2e38640. It is a leaf (no calls, no rip-relative references) that
takes a pointer and a length and mixes them with the pi constants 0x243f6a8885a308d3, 0x13198a2e03707344 and
0xa4093822299f31d0. What is it?

## Result

Observation: `<rustc_hash::FxBuildHasher as core::hash::BuildHasher>::hash_one::<&str>` compiled from
rustc-hash 2.1.0 with rustc 1.95.0 is byte-for-byte equal to 0x2f1b310..0x2f1b470 (352 B). The function has
no relocation fields, so this is a raw-equal window ([verify.py](verify.py), [records.json](records.json),
[offline.log](offline.log)). Two builds give identical objects. The 352 bytes occur once in the binary.

How the version was narrowed (all in [offline.log](offline.log)):

- The tail multiplies by 0x1427bb2d3769b199 and adds 0x44456f4434471b3b. These are K*K and 0xff*K for the
  FxHasher constant K = 0xf1357aea2e62a9c5 (the `str` hash adds the `hash_bytes` result, multiplies by K,
  then adds the 0xff terminator and multiplies again; the compiler folds the two steps). It then rotates left by 20.
- rustc-hash 2.0.0 and 2.1.0 rotate by 20; 2.1.1, 2.1.2, 2.1.3 and 2.1.5 rotate by 26. 2.0.0 and 2.1.0
  differ only in a comment, so this window cannot tell them apart: #115 links rustc-hash 2.0.0 or 2.1.0,
  **not** the 2.1.3 that several packet lock files resolve (jsonrpsee 0.26.1 asks for `rustc-hash = "2"`).
- Negative control: the same program with rustc-hash 2.1.3 gives a 346 B function, 302 of whose bytes differ
  by position.

One new window, 352 bytes, in [evm-rpc-fxhash-str.json](../../byte-windows/evm-rpc-fxhash-str.json) with
`dependency: vendored-crates`. The extent was not registered before. Inference (not proven here): the
router hashes a method name for the jsonrpsee `Methods` map, which is a rustc-hash `FxHashMap`.

## Harness

[src/main.rs](src/main.rs) takes `<FxBuildHasher as BuildHasher>::hash_one::<&'static str>` as a function
pointer behind `black_box`, so the generic is emitted out of line. rustc-hash =2.1.0 only, release profile
with opt-level 3, overflow checks, thin LTO, 16 codegen units, rustc 1.95.0, v0 mangling. Extractor, linker
and verifier as in the [tcp-connect packet](../RE-011-i3922-evm-rpc-tcp-connect-drop/README.md). The
program is only compiled, never run.

## Reproduce

From the repository root, on Linux x86-64 with rustc 1.95.0 and the crate in the lock:

```
d=research/work-items/RE-011-i3922-evm-rpc-fxhash-str
(cd $d && sha256sum -c MANIFEST.sha256)
python3 -B $d/verify.py
sh $d/build.sh NEW_DIRECTORY
PYTHONPATH=$d python3 -B $d/extract.py 'NEW_DIRECTORY/target/release/deps/evm_rpc_rh-*.rcgu.o' OUT $(cat $d/addresses.txt)
cmp OUT/objects.bin $d/objects.bin
```

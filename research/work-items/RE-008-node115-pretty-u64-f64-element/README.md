# RE-008 · serde_json pretty element writer for a (u64, f64) map row (0x4714880)

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Owner: `foundation`, dependency
`vendored-crates` (serde_json 1.0.154 generic). No first-party credit; no gate changes.

## Result

0x4714880..0x4714ca3 (1,059 B, complete FDE) equals a rustc 1.95.0 ThinLTO build of
`<serde_json::ser::Compound<&mut Vec<u8>, PrettyFormatter> as SerializeSeq>::serialize_element` for a map row
`(&K, &f64)` where the key's `Serialize` calls `serialize_u64`: 963 of 963 bytes outside relocation fields are equal
(96 relocation bytes). All 24 relocation fields resolve in the node (see [offline.log](offline.log)):

- 9 calls to `RawVecInner::reserve::do_reserve_and_handle` -> 0x43bd910;
- `serialize_u64` -> 0x37be790: the linked harness function has the same instructions as the node function;
- `SerializeTuple::serialize_element` (f64 value) -> 0x4714410, accepted by role only (`KNOWN_STARTS` in verify.py):
  that window is registered from RE-002-i3929-revm-serde-h2-vendor-wave4; this harness compiles a different 1,132 B body for it;
- 3 GOT loads of memcpy (GLOB_DAT import slot 0x64df508) and 4 GOT loads of core panic functions;
- 4 panic `Location`s with the node's file, line and column (`serde_json/src/ser.rs` 510:42, 524:42, 1979:9, 1989:9;
  the build remaps the crates.io path onto the node's `z_vendor/serde_json` path) and the shared unreachable message.

Caller: collect_seq 0x4607450 (already registered by RE-002-node115-pretty-pair-writers). The node's key type is not
identified: `Nt(u64)` (derived newtype) and `Ux(u64)` (manual `serialize_u64`) both give this body. The map is unnamed.

## Harness and settings

[harness](harness) is the RE-002-node115-pretty-pair-writers harness with serde_json 1.0.154, itoa 1.0.11 and two
added key types (`Nt`, `Ux`), built with `codegen-units = 4`, thin LTO, opt-level 3, overflow checks.
Negative control (`verify.py --control`, the same harness at codegen-units 8): the closest same-length body differs from
the node in 38 bytes outside relocations (the explicit `Ok` return `xor eax, eax` on the success path is missing).
Without the added key types, a plain u64 key is written through an out-of-line `<u64 as Serialize>::serialize` call
with the arguments swapped, which the node does not do (seen in a scratch build of the unmodified harness at 8 units;
not part of the logged evidence).

Not compared: exception tables. Sibling 0x4714cb0 (1,284 B, u64 key plus an integer value) has no close body in this
build and stays open.

## Replay

```sh
(cd research/work-items/RE-008-node115-pretty-u64-f64-element/harness && cargo +1.95.0 fetch --locked)
python3 research/work-items/RE-008-node115-pretty-u64-f64-element/verify.py
python3 research/work-items/RE-008-node115-pretty-u64-f64-element/verify.py --control
python3 research/work-items/RE-008-node115-pretty-u64-f64-element/register.py
python3 -m unittest tests/test_pretty_u64_f64_element_115.py
```

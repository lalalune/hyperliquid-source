# RE-002: owners of 232 small TypeId and upcast functions

- Component: foundation as research allocation only; every window is dependency-tagged. Issue #3929.
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: slots, constants and returned vtables are observations; trait and crate names are inferences from them.
- No new windows and no byte credit. This corrects labels and dependency tags only.

## Problem

[RE-001-node115-alt-serde-json-seq-tuples-w2](../RE-001-node115-alt-serde-json-seq-tuples-w2/README.md) matched these
bodies outside their relocation fields and took the name of the compiled body for every copy. The relocation fields are
what distinguishes the copies, so the names were wrong:

- 155 windows named `<String as Any>::type_id` load many different constants. None loads the `TypeId` of `String`.
- 39 windows named `StaticStrPayload as PanicPayload` return 33 anyhow vtables or an `IpAddr` vtable.
- 38 windows already said `Callsite::private_type_id` but carried the `rust-std` tag and the `String` symbol as an alias.

All 232 were tagged `rust-std`. None belongs to std.

## Result

| Function | Windows | Bytes | Tag now | Evidence |
| --- | ---: | ---: | --- | --- |
| `core::error::Error::type_id` | 128 | 1,792 | rust-core | Method slot 4 of a `dyn Error` vtable, with the `Display` supertrait pointer at slot 2 |
| `core::any::Any::type_id` | 19 | 266 | rust-core | Method slot 0 |
| `tracing_core::Callsite::private_type_id` | 38 | 532 | vendored-crates | Method slot 2 of a 24-byte type whose other methods are `DefaultCallsite` |
| hyper upgrade `Io::__hyper_type_id` | 8 | 112 | vendored-crates | Method slot 7, after the `AsyncRead` and `AsyncWrite` methods |
| `anyhow::error::object_boxed` | 33 | 363 | vendored-crates | Third field of an `ErrorVTable` record, right after `object_ref` |
| `http::extensions::AnyClone` upcasts | 6 | 66 | vendored-crates | Slots 2 to 4; the holder and the returned vtable both have the `TypeId` of `IpAddr` |

Independent checks:

- [probe.rs](probe.rs) prints `TypeId` values for 80 types, built with rustc 1.95.0 and its published std
  ([std-type-ids.tsv](std-type-ids.tsv)). The value for `String` occurs in one function of this shape, `0x5ca55e0`, which
  another packet had already matched and which keeps its label. Size and alignment agree for every type found.
- For all 33 anyhow functions, `object_ref` returns `self + 0x38` with the vtable of the inner error and `object_boxed`
  returns `self` with another vtable. The size in the second is always `0x38` plus the first size rounded up to 8. That is
  `ErrorImpl<E>` around `E`.

[RE-002-i11389-anyhow-errorvtable-types](../RE-002-i11389-anyhow-errorvtable-types/README.md) later named the error type of
three `object_boxed` functions (0x16d4510, 0x16d4540, 0x16d4550). `verify` expects its labels there, after checking that both
packets read the same `ErrorVTable`, `object_ref` and `dyn Error` vtable. `records.json` keeps the first label.

## Reproduce

```sh
p=research/work-items/RE-002-node115-type-id-upcast-owners
rustc +1.95.0 -O --edition 2021 $p/probe.rs -o probe && ./probe | cmp - $p/std-type-ids.tsv
python3 $p/owners.py verify
```

`verify` needs only committed files and derives every record again. `build` and `apply` made the one-time change.
Output is in [offline.log](offline.log). The node is never executed.

## Limits

- 83 distinct `TypeId` values stay unresolved. They depend on the crate metadata hashes of the original build. The label gives
  the value, so a later build of that crate graph can name them.
- The concrete callsite type is inferred from the neighbouring methods, not from its `TypeId`.
- The hyper trait name rests on slot position and, for some copies, neighbouring `H2Upgraded` methods. The hyper source was
  not available offline for this check.
- Function order was checked against anyhow 1.0.86 and http 1.3.1 sources. This does not identify the versions in the node.
- The original packet keeps its census unchanged, including the old names.

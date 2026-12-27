# RE-011 revm load_accounts over the HyperEVM precompile provider, 0x2668a20

Component `evm`, issue #3918, code of the crate revm-handler. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which source compiles to 0x2668a20..0x2668e7a (1,114 bytes)?

Result: `revm_handler::pre_execution::load_accounts` of revm-handler 41.0.0, instantiated for an Evm whose precompile
provider is the HyperEVM one. No byte differs outside relocation fields. Earlier packets read this function by hand:
[warm set](../RE-011-access-list-warm-set-115/README.md), [precompile refresh](../RE-021-precompile-refresh-115/README.md).

## Types read from the function

* The provider stands at Evm +0x3e0. It starts with the revm pair of precompile set and spec, and its warm address set
  is at provider +0x10, as in the matched [set_spec](../RE-011-i3921-evm-precompile-set-spec-2a6b7a0/README.md) at 0x2a6b7a0.
* The Context has 0x3e0 bytes. A context with a one-pointer database and revm's own `LocalContext` has 0x3f0. The
  harness reaches 0x3e0 with a local context that creates its buffer and its error text on demand (24 bytes), the shape
  known from [sstore](../RE-011-i3921-revm-host-sstore-2977910/README.md). A context that holds a database without
  fields has the same size, so the choice between the two is not decided by this function.

## What decides the bytes

* 16 codegen units, and none named in the profile: a named count also stops rustc from joining small units of the
  dependencies, and then the thread-local hash seed is read through a call. With 8 units the function has 1,328 bytes.
* One instantiation in the program. With four different contexts in one build two address computations change places.

## Operands

[records.json](records.json) lists every field with the destination read from #115 and what the rebuild has there.
[bodies.bin](bodies.bin) has empty fields. [placed.bin](placed.bin) has these destinations in the fields and is the
registered body.

* `set_spec` is a stand-in here (one small function with the same signature). The real one is matched in the packet above.
* `fs:-0x578` is the per-hasher seed of foldhash: the function mixes it with the constants of `gen_per_hasher_seed`.
* Equal outside their relocation fields: 0x5bdf610 (`WarmAddresses::set_precompile_addresses`), 0x143d5f0 (table growth),
  0x2a03a10 (drop of the address map) and 0x1770b40 (first use of the global hash seed). Equal data: the empty table header.
* The bodies of 0x2a318d0 (`rustc_entry` of the map from address to slot set, 377 against 341 bytes) and 0x2a32b00 (`insert`
  of a slot, 515 against 407) differ in this build. The names come from the source and the argument layouts.

## Limits

The provider is a stand-in with `repr(C)` and the observed offsets. Its context words after the address set are not
seen by this function. rustc 1.95.0, opt-level 3, overflow checks, thin LTO. `harness/ruint` is only a manifest for
the vendored ruint 1.20.0; it restores the optional dependency rand 0.9, which the feature `rand` of alloy-primitives needs.
Without that feature the hash seed is another one (1,053 bytes). No gate
changes.

## Reproduce

```sh
python3 -B research/work-items/RE-011-i3918-load-accounts/check.py            # saved bodies
python3 -B research/work-items/RE-011-i3918-load-accounts/check.py --rebuild  # builds again
```

A script takes the place of the linker and keeps the objects. Nothing is linked or run. The check also changes
every byte outside the fields in turn and requires that each change is found. Raw output: [offline.log](offline.log).

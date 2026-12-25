# RE-006 #3911 · The TCP codec sampler 0x47855c0 without compiler flags

- Component: `transport`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run. Nothing built is linked or run.
- Toolchain: rustc 1.95.0, opt-level 3, thin LTO, overflow checks, x86-64 Linux. No `-Cllvm-args`.
- Claim: the sampler, 1,098 bytes, equals #115 outside relocation fields; its unwind record and exception table are equal, which the earlier packet
  left open. No registry entry and no gate changes here.

## Question

[sampler-placement](../RE-012-node115-lz4-timing/sampler-placement/README.md) matches this function with `-disable-nounwind-inference`. Without the
flag its probe has the right length, but computes the address of the port before the call that hashes the key; #115 computes it after the call.
What does the flag stand in for?

## Result

**For a codegen unit.** The source is the same; only the unit of the hash function changes ([records.json](records.json), [results.tsv](results.tsv)).

The compiler moves the calculation before the call if it knows that the call cannot unwind. It learns that from the body of
`RandomState::hash_one`, if that is in the same unit. The earlier probe was compiled in one unit. With 16 units, rustc's default for a release build,
the hash function is in another unit than the sampler, and the code of #115 comes out.

Control ([one-unit.json](one-unit.json), built and checked by `--rebuild`): the same crate in one unit gives 1,098 bytes with other code.

## Limits

- `codegen-units = 16` is written out in the harness. Without the setting rustc joins the units of so small a crate
  ([unset-codegen-units](../RE-002-i11391-unset-codegen-units/README.md)), and the function does not match. The node's crate is larger.
- Draw, construction and update of the observer are external signatures, and its internals are opaque, as in the earlier packet.
- The allocator is a shim with jemalloc's signatures. Relocation fields are not placed here; the earlier packet did that.

## Ready for the registry

The row is in a shard of another worker and is not changed here. The flag can go from its label and from `builds.tsv` of
[the closure](../RE-012-i3911-transport-identity-closure/README.md).

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-codec-sampler
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # both builds twice, about ten seconds
    python3 -m unittest tests/test_transport_4of4_dec24_codec_sampler_115.py

[offline.log](offline.log) is the output of the second command.

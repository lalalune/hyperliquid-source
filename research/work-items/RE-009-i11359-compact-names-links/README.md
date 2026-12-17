# RE-009 · #11359 · Decode display-name and staking-link rings from borrowed compact allocations

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Native observations and joins

Both nonempty collection visitors use the [checked two-span order](../RE-009-i11359-compact-ring-maps/README.md).
As in the named validators, the supported fixture subset requires unique
keys, valid UTF-8 and known variant tags. A rejected row invalidates
the affected capture, preserving independent siblings.

* [Slot 19](../RE-009-node115-rmp-display-name-root/README.md), Exchange
  +0x3f88, visitor 0x4d9e710. For 48-byte rows the string record
  starts at +24. Instructions 0x141b61c and 0x141b620 pass its
  second and third words to 0x141a8c0. The report hashes a u64
  byte length followed by exactly that many bytes. No terminator,
  codepoint count or normalization is involved. Empty names still
  contribute eight zero bytes. Only nonempty names need an allocation.
  The first string word is not consumed by this visitor.
* [Slot 40](../RE-009-node115-rmp-staking-link-root/README.md), Exchange
  +0x40a0. Visitor 0x472ea70 requires a single child, then calls
  0x3c56090 on the same input. Each 41-byte row stores a 20-byte key,
  a variant byte and a 20-byte payload. At 0x4715460 the selected
  variant receives the payload, with an additional tag word at
  child 3. We require 0, 1 or 2 as in the named schema. Unknown
  tags stay missing even though the native valid-value dispatch
  only tests 0 and 1 before its final arm.

Tests include multibyte text, an empty name, non-UTF-8 bytes past
the declared end, missing and truncated name buffers, invalid
variants, all 27 tag triples, the single-child wrapper and empty
maps. Nonempty alternate map iterators are outside this increment.

## Replay offline

Run at the repository root. The [selected output](offline.log) records the
tested parent, Rust input hashes, validator result and focused tests.

```sh
p=research/work-items/RE-009-i11359-compact-names-links
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-009-i11359-compact-ring-maps/check.py
PYTHONPATH=research/work-items/RE-009-node115-rmp-display-name-root python3 -B -c 'import verify; verify.native()'
PYTHONPATH=research/work-items/RE-009-node115-rmp-staking-link-root python3 -B -c 'import verify; verify.native()'
CARGO_BUILD_JOBS=2 cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test checkpoint_root
```

These are static checks and synthetic materialized images. Local engine
state still supplies no #115 captures. No digest is returned for an
incomplete report, and no live replay or acceptance gate is claimed.

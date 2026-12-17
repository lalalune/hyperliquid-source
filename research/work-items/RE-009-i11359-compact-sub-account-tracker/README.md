# RE-009 · #11359 · Read the compact sub-account tracker from dense allocations

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Slot 6 at Exchange +0x3c58 has two children. Visitor 0x37b96a0
visits the first 72-byte collection, then the second at +72. The
reader resolves their stored buffer words only through caller-supplied
fixture images. Both methods use +16 to drive iteration but +48 for
the count leaf. The supported fixture subset requires these counts
to agree.

## Native observations

* 0x46a6040 walks 56-byte entries from the buffer at +8. The 20-byte
  key starts at +32. The value starts at +0 and reaches 0x3d6a0b0,
  a vector visitor with 64-byte records and an independent length.
  0x3716610 visits the name at +0 and the addresses at +24 and +44.
  The name reaches the [length-prefixed string writer](../RE-009-node115-rmp-display-name-root/README.md).
* 0x46a3480 advances by 48 bytes. The current value pointer is biased
  by 28. The key starts 20 bytes before it, at row +8. Both use the
  twenty-byte Address writer. The prior eight bytes are not included.
* The destination is three children in each collection. In the first
  collection, all nested name and address streams accumulate across
  entries. Each vector contributes one qword length regardless of
  whether any of its elements were visited.

## Tests and limits

The fixtures distinguish all four address columns, an empty name,
multibyte text and an empty vector. Poisoning unused words does not
change the capture. Disagreeing counts, duplicate keys, invalid UTF-8
and incomplete inputs are outside the supported subset. No dense
map lookup structure or cross-collection business rule is inferred.

## Replay offline

Run at the repository root. The [selected output](offline.log) records the
tested parent, Rust input hashes, validator result and focused tests.

```sh
p=research/work-items/RE-009-i11359-compact-sub-account-tracker
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/check.py"
CARGO_BUILD_JOBS=2 cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test checkpoint_root
```

These are static checks and synthetic materialized images. Local engine
state still supplies no #115 captures. No digest is returned for an
incomplete report, and no live replay or acceptance gate is claimed.

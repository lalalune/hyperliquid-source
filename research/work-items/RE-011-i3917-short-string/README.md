# RE-011 · #3917 · Key of a name

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One new FDE, `0x1546aa0..0x15472aa` (2,058 bytes), registered under `foundation`.
Addresses are ELF VAs. Static comparison only. No captured executable ran. No
gate change.

## Observations

The bridge contract registry `0x154d390` and its row fold `0x155cd10` call this
function to turn a token or chain name into a `u128`. A name of at most 16 bytes
is its own key. A longer one gets ten letters `A` to `Z` from its hash, and the
key of those. A map behind a lock at `0x64f00b0` keeps the long names. It takes
new ones while it holds fewer than 100,000. The behavior was already
[interpreted](../RE-001-node115-shortstring-intern-cid-key/). New here is the
match.

## Reconstruction

[short_string.rs](base/src/short_string.rs) is 1,745/2,058 bytes raw equal and
1,742/1,742 equal outside its 79 relocation fields. The recursion `0x15472b0` in
the same file has had a window before. The static, the closure table and the two
panic Locations are equal as whole objects, with the destination of each pointer
slot.

These choices were needed. They are inferences from code generation:

- The part for long names is a closure behind `unwrap_or_else`.
- The length of the map is read under its own read lock, before the write lock.
- The function is in a library below the binary. In one crate the calls to
  `0x15472b0` are direct instead of through the GOT.
- `parking_lot` 0.12.3 is built without overflow checks. With them the build has
  one more address test per lock.
- Three codegen units (two match as well, four do not) and an import limit of 100.
  Limits of 80, 90 and 110 do not match.
- Two neighbours that are not from the node ([set](base/src/neighbour_set.rs),
  [sort](base/src/neighbour_sort.rs)). They keep string hash and `Vec` growth out
  of line. Without either the function does not match.

## Reproduce

From the repository root with Python 3.12 and Rust 1.95.0 on Linux x86-64. The
crates of `Cargo.lock` must be in the local cargo cache:

```sh
p=research/work-items/RE-011-i3917-short-string
python3 -B "$p/verify.py"
cargo +1.95.0 test -p base --release --offline --locked --manifest-path "$p/Cargo.toml" --target-dir work/short-string
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[verify.py](verify.py) makes two clean builds and requires equal output. It
checks type, addend, symbol and destination of each field, and that no two
symbols share an address. It rejects every single-byte flip, each omitted or
redirected field and a truncated body. The [test](base/tests/model.rs) compares
the source with [the interpreted model](../../../src/node115-shortstring-intern/)
on the 263 recorded keys and past the limit of the map. [Results](offline.log).

## Limits

- Destinations are read from the target and checked, not predicted.
- Import limit, unit count and neighbours describe this small build. They are not
  claimed for the node.
- All names are ours. Unwind records were not compared.

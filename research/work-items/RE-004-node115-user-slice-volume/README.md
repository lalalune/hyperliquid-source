# RE-004 · #3913 · Scaled volume over a user list

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
[Rust](src/lib.rs) with the published `indexmap` 2.10.0. Static only.

## Evidence

Change types: non-ui

Proof of change: two complete first-party FDEs from one generic function.

| ELF VA | Bytes | Result |
| --- | ---: | --- |
| `0x543e100..0x543e5a4` | 1,188 | 1,048/1,048 bytes outside 35 relocations equal, 1,048 raw equal |
| `0x543dc50..0x543e0f4` | 1,188 | 1,048/1,048 bytes outside 35 relocations equal, 1,049 raw equal |

Every relocation is bound to its linked destination. Two builds gave the same
bodies, and every one-bit change to either target body failed.
[records.json](records.json) has the target bodies, digests, differences and
bindings; the `.hex` files are the unlinked Rust bodies.

## Observations

The arguments are an optional list, a seed and a reference to the volume maps.
List elements are 0x40 bytes with an address at +0x18. For each element the body
adds the user's scaled volume across all perp venues and the spot map to the
running total. An absent or empty list returns the seed. Each body has one direct
caller, 0x5ab8064 and 0x5ab81d4.

The per-user work is the [seeded fold](../RE-004-node115-volume-folds/README.md)
matched at 0x561dba0 and 0x56195a0. Here the perp lookup is inlined, so a
standard `HashMap` cannot stand in for it. The additions saturate and report. The
raw total is discarded, but its carry is still reported.

## Inference and limits

- The perp row sits before the stored hash in each entry. rustc chose this only
  when the row had a byte with invalid values in its first part; a `bool` at +0,
  +8 or +0x20 works, and no `bool` does not. The field's type is not known, and
  the choice of +0 in the source is arbitrary.
- The key's `Hash` method is `#[inline]`. Without it the hash call receives a
  different copy of the address.
- The build uses sixteen codegen units; two did not match. A second user of the
  perp map, `remove`, keeps hash and find out of line. These are reproduction
  conditions and do not describe the original build.
- `0x4717440`, `0x3ee6740` and `0x4716cc0` belong to other packets. They are
  relocations here, and our copies are not claimed to match them.
- First-party Locations are compared in the target only; our local ones name this
  source file. Names are inferred, and the list's meaning is not established. No
  component gate changes.

## Reproduce

Cargo needs the three locked packages in its cache, or access to crates.io.

```
python3 research/work-items/RE-004-node115-user-slice-volume/verify.py
cargo +1.95.0 test --locked --manifest-path research/work-items/RE-004-node115-user-slice-volume/Cargo.toml
python3 -m unittest tests.test_user_slice_volume_115
```

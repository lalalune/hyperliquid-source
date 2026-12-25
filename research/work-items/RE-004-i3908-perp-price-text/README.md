# RE-004 #3908: perp price text to non-zero units (0x28b5a70, 0x518e370)

Component `assets`, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Bounded question: can the complete FDEs `0x28b5a70..0x28b5d8e` and `0x518e370..0x518e68e` be rebuilt from independent
Rust? No gate changes.

## Result

Two first-party FDEs, 798 B each, with no difference outside relocation fields (746 B and 748 B raw-equal). One rebuilt
function matches both copies. All 13 relocation fields of each copy refer to the expected destination. The copies call
different drop glue (`0x277e390`, `0x57e1600`) and share every other destination.

## Observed

- Arguments: a result slot, the asset metadata, an asset number and a `String` by value. The string is freed on every path.
- A string longer than 100 bytes gives error `0x158`.
- `0x43099f0` parses the text. Its error is returned unchanged.
- The asset number is split by 10,000. The quotient must equal the word at `+0x50` of the metadata and the remainder must
  be below its row count, else it panics (`l1/src/perp_meta.rs:163:38`).
- The byte at `+0x1d` of the 32-byte row is subtracted from 6 with an overflow check (`l1/src/perp_meta.rs:287:28`).
- `0x421e9d0` scales the decimal with mode 2 and that number of digits. Its error is dropped and replaced by `0xad`.
- A scaled value of zero also gives error `0xad`. Otherwise the result is the value.

## Source shape

- The zero check is a separate function that ends in `NonZeroU64::new(v).ok_or(..)`. The unused error is still built and
  dropped on the success path, which the node does too.
- The parser body is visible to ThinLTO, so the compiler knows that the result slot does not escape.

## Inferred or unknown

Names are inferences, including "price", "size decimals" and "units". The meaning of scale mode 2 is unknown. The
callers are not rebuilt here. The scaler, the decimal library and the allocator are boundaries: the harness models only
their signatures, and its stand-ins for them only serve the tests. The parser body in `base.rs` is there for its effect
on the caller and is not compared with `0x43099f0`. Blank lines in `l1/src/perp_meta.rs` keep the panic locations.

## Reproduce

From the repository root, with rustc 1.95.0 and Python 3:

```sh
bash research/work-items/RE-004-i3908-perp-price-text/replay.sh   # two clean builds and unit tests
python3 research/work-items/RE-004-i3908-perp-price-text/census.py --verify
python3 -m unittest tests.test_assets_i3908_perp_price_text_115
```

[offline.log](offline.log) is the replay output. The harness has no dependencies and no lockfile. The test flips
one bit outside and inside the relocation fields as negative controls. The captured node was only read, never
executed. MIT.

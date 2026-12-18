# RE-002 · alloy-consensus RLP field encoders in node #115 (#3929, part p01)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The captured binary is read statically and never executed.

## Result

Three uncompared `.text` FDEs from the vendored-crates p01 list match a local rebuild
(6,582 B, 6,527 B equal before relocation). Every relocation field resolves to an equal callee
or to a `core::panic::Location` with the same line, column and path below the crate directory.

| Start | Bytes | Function |
|---|---:|---|
| `0x1428460` | 2,212 | `<TxEip7702 as RlpEcdsaEncodableTx>::rlp_encode_fields` |
| `0x142aee0` | 2,334 | `<TxEip4844 as RlpEcdsaEncodableTx>::rlp_encode_fields` |
| `0x142d420` | 2,036 | `<TxEip1559 as RlpEcdsaEncodableTx>::rlp_encode_fields` |

Attribution: `dependency = "vendored-crates"`, alloy-consensus 2.1.1 (MIT OR Apache-2.0).
This is upstream code, not first-party credit, and no gate changes.

## What the pins show

* `ruint 1.20.0`. With ruint 1.21.1 the bodies are the same size but differ in the U256
  bit-length sequence (`add`/`or 0x40` order and registers, about 0.965 similar). With 1.20.0
  they are equal.
* `alloy-eip2930 0.2.3`. Each body references a Location at `alloy-eip2930/src/lib.rs:15:68`,
  the `RlpEncodable` derive. In 0.2.4 that derive is on line 19. In 0.2.3 it is on line 15.
* The harness is the one from [RE-002-i3929-alloy-rlp-vendor-census](../RE-002-i3929-alloy-rlp-vendor-census/)
  with the exact node release profile (`lto = "thin"`, `overflow-checks = true`, `strip = "symbols"`,
  no opt-level or codegen-units line) and the two pins above.
* The same build also matches `<TxEip2930 as RlpEcdsaEncodableTx>::rlp_encode_fields` at `0x142faa0`.
  That function is on another part list, so it is left to that worker and not registered here.

## Matcher

`match.py` is the p01 matcher. Its `crate_path` now also reduces absolute `.../z_vendor/<crate>/src/`
paths, so a registry path and a vendored path to the same file below the crate directory compare equal.
Line and column must still be equal.

## Reproduce

```
cd research/work-items/RE-002-i3929-p01-alloy-consensus-rlp/harness
cargo +1.95.0 fetch
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --offline
cd .. && python3 match.py --generate harness/target/release/deps --packet .
python3 match.py --packet .
python3 tools/register_census_delta.py research/work-items/RE-002-i3929-p01-alloy-consensus-rlp
```

All numbers are in [offline.log](offline.log).

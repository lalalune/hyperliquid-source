# RE-010: field matcher of the Exchange state record (#3912)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
addresses. Static comparison only; no captured program was run.

## Result

`derive(Deserialize)` on a 59-field `Exchange` record reproduces eight whole functions, 46,767
bytes, outside their relocation fields. 45,259 bytes are raw-equal.

| Function of the derived matcher | Error type | Bytes | Addresses |
| --- | --- | ---: | --- |
| `visit_bytes` | `rmp_serde::decode::Error` | 10,724 | 0x2ba84b0, 0x3bd7d50, 0x5474e00 |
| `visit_str` | `rmp_serde::decode::Error` | 2,919 | 0x2baaea0, 0x3bdb2b0, 0x54777f0 |
| `visit_str` | `serde_json::Error` | 2,919 | 0x2baba10, 0x3bda740 |

## Observations

* The matcher maps 59 names to the numbers 0 to 58 and everything else to 59. Names and order are in
  `harness/l/src/lib.rs`.
* Two fields accept a second name: `default_hip3_limits` also reads `default_perp_dex_limits`, and
  `hip3_no_cross` also reads `hip3_isolated_only`. Without these aliases our two functions are 10,308
  and 2,821 bytes long (a build made while recovering the names; not in the log).
* The matchers are called by 0x1850600, 0x2fd7260 and 0x4827e70 (MessagePack) and by 0x1d7f620 and
  0x3efb050 (JSON). The callers of these five readers, or the functions they call directly, refer to the
  text `struct Exchange with 59 elements`. The test follows these references.

## Comparison

`match.py` uses the comparator of `RE-008-alt-state-decoders/census.py`. It compares every post-ThinLTO
harness function with every #115 unwind range of the same length, then checks the masked fields. The four
jump tables of `visit_bytes` and the one of `visit_str` lead to the same offsets. All 69 string constants
of `visit_str` are equal. Its three other masked fields are GOT calls to an external function; the import
on the target side is recorded as external, not compared by name. `visit_bytes` has no calls.

## Limits

* Field types are opaque in the harness. The matcher does not depend on them, so this packet says
  nothing about them. The five map readers remain uncompared.
* The second names are read, never written, by these functions. Which release wrote them is not known.
* Unwind records were not compared. No gate changes.

## Replay

```sh
p=research/work-items/RE-010-node115-exchange-field-visitors
export CARGO_TARGET_DIR=$PWD/work/exchange-fields RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
(cd $p/harness && cargo +1.95.0 build --release --offline --locked)
python3 $p/match.py --verify --rebuild $CARGO_TARGET_DIR/release/deps
python3 -B -m unittest -v tests.test_exchange_field_visitors_115
```

# RE-005 #3923 · JSON DelayedActionBroadcaster reader 0x3c13190

- Component: action-wire, `dependency: vendored-crates` (the generic body is serde_json code, as in RE-005-i3912-json-delayed-action)
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Static comparison only. No captured code was executed. No gate change.

## Result

`harness/` (rustc 1.95.0, ThinLTO, codegen-units 16, serde_json 1.0.152 with `raw_value` and `unbounded_depth`) builds
`<DelayedActionBroadcaster as Deserialize>::deserialize` for `serde_json::Deserializer<StrRead>` with the length of 0x3c13190..0x3c1351e
(910 B). All 838 bytes outside the 18 four-byte relocation fields are equal, and every relocation destination decodes to the #115
function, GOT slot or data that the harness relocation names (`offline.log`). The three panic `Location` records differ only in the
length of their file path: #115 was built from `/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/read.rs` (570:9) and `de.rs`
(1882:17); the harness uses this repository's vendored copy, with the same line and column. Nothing is filled in from #115:
bodies.bin holds the harness body with relocation fields zeroed.

## Observations

- Two direct calls, at 0x3fd82b5 and 0x3fd8a33, both inside the JSON DelayedAction reader 0x3fd7b40 (registered by
  RE-005-i3912-json-delayed-action, which named 0x3c13190 as its `broadcaster` reader and left it unmatched at 931 B against 910 B).
- The variant identifier visitor 0x3f80220 compares the key with `Evm` (3 B) and `Broadcaster` (11 B) at 0x5eac0a. The `Evm`
  payload is read by 0x3d411c0 (a 32-byte FixedBytes deserializer); the `Broadcaster` payload is read inline through
  `deserialize_str` 0x3fd1e90 into a 20-byte buffer.
- The reader tests `disable_recursion_limit` at Deserializer +0x48 and decrements `remaining_depth` at +0x49: serde_json was built
  with `unbounded_depth` and `raw_value` (without the raw buffer those fields sit at +0x30).

## Inferences

- The enum is `DelayedActionBroadcaster { Evm(EvmTxHash(FixedBytes<32>)), Broadcaster(Broadcaster(Address)) }`, externally tagged.
  The wrapper names come from earlier models (RE-001-node115-evm-broadcaster); the binary shows only the variant names.
- The FixedBytes and Address deserializers are this repository's models (RE-011 `alt_evm_primitives`, RE-008 `H160`/`Address`), not
  the upstream crates; they are callees here and get no credit.

## Unknowns

- A second copy, 0x22ec630 (887 B), is called twice from the other JSON DelayedAction band 0x1f5ab90. Its callees correspond
  one for one, but its code keeps the result on the stack and places the unit-variant error inline; this harness does not give it
  (codegen-units 1 to 16 give 910 B or 1795 B). Not claimed.

## Controls

`verify.py --controls` rebuilds without `unbounded_depth` and without `raw_value`; each loses the window (`offline.log`).

## Reproduce

Python 3.12, rustc and cargo 1.95.0, from the repository root:

```sh
p=research/work-items/RE-005-node115-json-broadcaster-reader
python3 -B $p/verify.py
python3 -B $p/verify.py --build
python3 -B $p/verify.py --controls
python3 tools/run_tests.py --only tests/test_json_broadcaster_reader_115.py
```

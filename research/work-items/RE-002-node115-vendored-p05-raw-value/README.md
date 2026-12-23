# serde_json `deserialize_raw_value` of the RPC batch probe in node #115 (vendored-crates part 5, issue #11389)

`RE-011-i3922-evm-rpc-json-from-str` builds `serde_json::from_str::<Vec<&RawValue>>` and `from_str::<IgnoredAny>` from
source and registers those two functions. This packet runs that packet's `build.sh` unchanged (`build.sh` here) and
registers the one other serde_json function of the build that is a complete node #115 function with no window yet.

| Result | Value |
|---|---|
| Complete functions equal outside relocation fields | 1 (200 bytes) |
| Bytes also equal without masking | 188 |
| Builds compared | 2 separate builds, identical selection (`offline.log`) |

| Address | Bytes | Function |
|---|---:|---|
| 0x1d77a00..0x1d77ac8 | 200 | `serde_json::de::Deserializer<StrRead>::deserialize_raw_value` with the `&RawValue` visitor (serde_json 1.0.152, `raw_value`) |

The record is a complete `.eh_frame` function of #115 that no other window covers. The compiled body has the same length
and the same bytes outside its relocation fields. The relocation fields are zero in the objects; they are not filled from
the target: `check_location_proof` (from `RE-002-i3929-serde-content-visitor-census`) checks that each target operand
names an object of the right kind. `census.py` verifies the stored record against the capture; the test flips a byte
and changes the extent and checks that both are rejected.

## What is and is not shown

- Owner: `RE-001-node115-function-owners` gives crate:serde_json (library-location). It is library code: the window
  carries `dependency: vendored-crates` and component `evm-rpc`, the component of its caller chain, as the from_str
  windows of RE-011 do. In #115 its one direct caller is 0x267cf50, the `Vec<&RawValue>` sequence visitor, reached from
  `deserialize_seq` 0x1e2e1e0 and `from_str` 0x1d78580, which the RPC router 0x2e3cb60 calls.
- Not included: the sequence visitor 0x267cf50 itself. In this build its body is not equal to the target (it is not
  selected by `census.py`); #115 keeps both `has_next_element` and `deserialize_raw_value` as calls there.

## Reproduce

```sh
bash build.sh OUT1 && bash build.sh OUT2
python3 census.py --write OUT1 OUT2
python3 census.py
```

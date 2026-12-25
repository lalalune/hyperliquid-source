# serde_json `from_str::<Action>` of node #115 (vendored-crates part 5, issue #11389)

`RE-005-i3912-json-action-readers` builds the JSON `Action` reader 0x2bd34f0 from source. In #115 that reader has
three call sites; one is in 0x1d77ef0, a complete 335-byte function: `serde_json::de::from_str::<Action>` with
`from_trait` inlined into it. It takes the `&str` as pointer and length, builds the `StrRead` deserializer with
`remaining_depth` 128, calls 0x2bd34f0, skips trailing whitespace, reports `TrailingCharacters` (code 0x16) through
`peek_error` 0x1d75420 and frees the scratch buffer. This packet compiles that function.

| Result | Value |
|---|---|
| Complete functions equal outside relocation fields | 1 (335 bytes) |
| Bytes also equal without masking | 302 |
| Builds compared | 2 separate builds, identical selection (`offline.log`) |

| Address | Bytes | Function |
|---|---:|---|
| 0x1d77ef0..0x1d7803f | 335 | `serde_json::de::from_str::<Action>` (serde_json 1.0.152) |

## Build

`build.sh OUT` runs `RE-005-i3912-json-action-readers/build.sh` unchanged into `OUT/base`, then recompiles its
upper-mode `main.rs` with one change: the plain caller `fn s(b: &str) -> serde_json::Result<Action>` is no longer
referenced, and `probe.rs` adds two `async fn` callers of `serde_json::from_str::<Action>` that `main` polls once.
The flags are those of the RE-005 upper mode (rustc 1.95.0, opt-level 3, 16 codegen units, ThinLTO), plus
`-Csave-temps` so that `census.py` can read the post-LTO objects and their relocations.

Trial builds made before this packet (commands and outputs in `offline.log`):

- RE-005 upper mode as built (one plain `fn` caller): `from_str` is inlined into the caller and `from_trait`
  (335 bytes, reader passed by pointer) stays out of line. Two plain `#[inline(never)]` callers: the same.
- The same two callers with one codegen unit: `Action::deserialize` is inlined too (a 12,768-byte `from_trait`).
- With `-Zinline-mir=no` (a nightly flag, not the recorded toolchain): `from_str::<Action>` is 335 bytes and equal.
- With two `async fn` callers (stable; this packet): `from_str::<Action>` is 335 bytes and equal, called twice.

Inference, not shown: the MIR inliner of rustc does not inline into coroutine bodies, so `from_str` reaches LLVM as
a function of its own, and LLVM inlines `from_trait` (one caller) into it. In #115 the caller 0x2ae41e0 starts with a
jump table on the state byte at `+0x21a`, as a coroutine poll function does; the other caller 0x2cde430 does not. The
probe reproduces the function, but how the original source keeps `from_str` out of line at 0x2cde430 is not known.

## What is and is not shown

- The relocation fields are zero in the objects; they are not filled from the target. `check_location_proof` (from
  `RE-002-i3929-serde-content-visitor-census`) checks that each target operand names an object of the right kind.
  `census.py` verifies the stored record against the capture; the test flips a byte and changes the extent and
  checks that both are rejected.
- Owner: serde_json generic code instantiated for the action-wire `Action` type. The window carries
  `dependency: vendored-crates` and component `action-wire`, the component of 0x2bd34f0.
- Not included: three drop-glue bodies of the build (0x3b627f0 and 0x3b62920, 129 bytes; 0x21d8d70, 48 bytes) are
  equal to unregistered #115 functions, but `census.py` keeps serde_json-owned bodies only and the #115 types of those
  three are not established. The callers 0x2ae41e0 and 0x2cde430 and `drop_in_place::<Action>` 0x1dad070 are not
  compared.

## Reproduce

```sh
bash build.sh OUT1 && bash build.sh OUT2
python3 census.py --write OUT1 OUT2
python3 census.py
python3 tools/run_tests.py --only tests/test_vendored_p05_action_from_str_115.py
```

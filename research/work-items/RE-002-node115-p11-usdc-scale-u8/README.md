# RE-002 node #115: UsdcNtlScale reader over U8Deserializer (p11)

Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and an MIT Rust probe; nothing from the node is executed. No gate change.

## Result

Three complete .text FDEs, 166 B each (498 B), equal in every byte outside five 4-byte relocation fields to one
compiled body (440/498 raw-equal). These are NEW windows: none of the three extents was registered on main when
this packet was written (checked after `git fetch`; `overlaps.py` prints nothing).

| target | caller (registered) | rmp `Error::custom` callee | `Expected` fmt |
| --- | --- | --- | --- |
| 0x25df300 | next_element_seed 0x233f930 | 0x18be120 | 0x25ebcc0 |
| 0x46a79a0 | next_element_seed 0x3b6d680 | 0x3046740 | 0x46de1d0 |
| 0x50bee80 | next_element_seed 0x4e17120 | 0x4892290 | 0x50d9400 |

Compiled function: `<UsdcNtlScale as Deserialize>::deserialize::<U8Deserializer<rmp_serde::decode::Error>>`
with serde 1.0.229 / serde_derive 1.0.229 / rmp-serde 1.3.0, rustc 1.95.0, opt-level 3, overflow checks, ThinLTO.

## Observations (from the target)

* The body builds `Unexpected::Unsigned(u8 as u64)` and a two-argument `fmt::Arguments` (pieces at 0x44f07a,
  "invalid type: ..."), passes the visitor as `&dyn Expected` and calls `rmp_serde::decode::Error::custom`.
  This is the serde_core default `Visitor::visit_u8`, which calls `visit_u64`, which calls `Error::invalid_type`, all inlined.
* The `Expected` vtable fmt method is the registered expecting window that writes "tuple struct UsdcNtlScaleSerde"
  (all three copies; refs.py).
* After the call, tag 9 (Ok) copies only one f64 (movsd at +8) and returns tag 9; any other tag copies the 32-byte
  error. So the function returns `Result<V, Error>` where V is an 8-byte float value built from the
  UsdcNtlScaleSerde visitor result. The plain derived reader of `UsdcNtlScaleSerde` gives 114 B in the probe, with no
  such split: the split is a `.map(From::from)` from a two-field tuple to an f64 value.
* Each copy has one direct caller, `SeqDeserializer<Copied<Iter<u8>>, rmp Error>::next_element_seed` (registered,
  RE-005 wave20), called from the Clearinghouse bin sequence visitor (registered, RE-007-risk-clearinghouse-sequence).

## Inference

The source shape is `#[serde(from = "UsdcNtlScaleSerde")]` on an f64 newtype, with
`UsdcNtlScaleSerde(f64, u64)` (the layout RE-001-node115-vendored-p05-json-access matched for its JSON reader and that
RE-007-risk-clearinghouse-sequence uses as `Rate`). The From conversion keeps field 0 unchanged (the Ok path copies
it without arithmetic). The outer type name and the second field type are not recovered; the harness names are
stand-ins of the same layout.

## Build devices (not claims about the node source)

* Types sit in their own module.
* `rmp_serde::from_slice::<S2<UsdcNtlScale, u64>>` keeps the tuple visitor `visit_u64` inlined into the reader.
* Taking the reader address keeps its sret return (`mov rax, rbx`); without it the reader is internal to its
  caller unit and comes out at 160 B without that instruction. In #115 the caller is in another unit.

## Attribution

Owner table (RE-001-node115-function-owners): lead, `crate:serde_core`, rule callers-dependency. Registered as
component `foundation`, `dependency: vendored-crates` (`vendored-crates:serde_core`); no first-party credit.
The visitor type (UsdcNtlScaleSerde) is first-party, as its registered expecting windows under `assets` show.

## Reproduce

```
python3 research/work-items/RE-002-node115-p11-usdc-scale-u8/rebuild.py
CARGO_INCREMENTAL=0 python3 research/work-items/RE-002-node115-p11-usdc-scale-u8/rebuild.py --build NEW_EMPTY_DIR
python3 research/work-items/RE-002-node115-p11-usdc-scale-u8/refs.py
python3 tools/run_tests.py --only tests/test_p11_usdc_scale_u8_115.py
```

The first line replays the stored bodies (no build); the second builds from scratch and must reproduce them; the
third prints the callee, vtable and string referents. The build goes through the fixed path
`/tmp/node115-p11-usdc-scale-u8` (a symlink to the checkout) because Cargo hashes path dependencies into crate
names. Dependencies are the repository vendored crates (`[patch.crates-io]`), offline and locked.
[offline.log](offline.log) has the commands and outputs behind every number here.

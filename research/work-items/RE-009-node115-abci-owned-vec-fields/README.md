RE-009 (issue 3923): rmp-serde Compound::serialize_field instances of the abci state writers (12 functions, 1,980 B)
=================================================================================================================

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Static analysis only. The captured node was not executed.

**Result.** The probe (`probe/`: rustc 1.95.0, ThinLTO, 16 codegen units, serde 1.0.228, rmp-serde 1.3.0,
rmp 0.8.15, chrono 0.4.38 from `src/node115-base/vendor`) compiles four `Compound::serialize_field` bodies that match
12 node functions: every byte outside relocation fields is equal (`check.py`, `offline.log`). Relocation fields are
masked and bound by `harness.py` of `RE-009-node115-abci-config-readers`: each compiled symbol resolves to one node
address per window. Callee addresses come from the node, so this packet does not prove callee identity.

| Body | Node functions | Value written |
|---|---|---|
| 93 B | `0x282eef0`, `0x5b699c0` | newtype struct named `Time`, through `serialize_newtype_struct`; runtime key |
| 105 B | `0x282f170`, `0x44fcaa0`, `0x4e0da40`, `0x44fc140` | chrono `NaiveDateTime`, as `collect_str` of its Debug form; runtime key |
| 248 B | `0x282f070`, `0x44fcf60`, `0x5b6b390` | `u64` under the constant key `bridge2_withdraw_fee` |
| 210 B | `0x282fd60`, `0x44f8df0`, `0x5b689c0` | a set written by `collect_seq` under the constant key `halted_assets` |

`0x44fc140` comes from the owned `Vec<u8>` writer; the other three 105 B functions use `&mut FallibleWriter`.
The 93, 248 and 210 B functions all use the owned `Vec<u8>` writer.

Observations (node 115)
- Writer type: the struct-map flag is read at `[rsi+0x1b]` in the owned-writer instances (`Serializer<Vec<u8>, _>`,
  24-byte writer first) and at `[rsi+0xb]` in the `&mut FallibleWriter` instances. The probe adds two writers to the
  wave-8 harness of `RE-009-i3923-abci-rmp-serde-wave8`: `Serializer::new(Vec::new()).with_struct_map()` and
  `Serializer::new(Vec::new())`.
- The 105 B bodies call `0x227e960` or its copies, which format `NaiveDate` Debug, the byte `T` (0x54) and
  `NaiveTime` Debug into a `String` and write it with `write_str`: chrono's `impl Serialize for NaiveDateTime`.
- The 93 B bodies pass the literal `Time` (length 4) to `serialize_newtype_struct` at `0x226cf70`, which compares the
  name with `_ExtStruct`.
- Callers: `0x274fba0` (abci state writer; calls `0x282eef0` twice, `0x282f070` and `0x282fd60` once each), its copies
  `0x5aec1f0` and `0x4481380`, and `0x27502f0`, `0x276a2d0`, `0x4481b40`, `0x4d93030` for the 105 B bodies.

Inferred, not observed
- The inner type of `Time` is a stand-in (`TimeInner` of the wave-8 harness); only the call is compared. The set's
  element type (`BTreeSet<u32>`) is a stand-in; `collect_seq` is a separate function reached by a tail jump.
- These are generic rmp-serde functions instantiated for node types, so they are registered as `vendored-crates`
  dependency code, not first-party abci credit.

Not matched (negative results)
- `0x282fca0` and `0x5b6bcf0` (179 B, constant key `moh`, tail jump to the 1,844 B encoder `0x2bc2700`): the probe
  inlines this serialize_field into its caller, so no body of that size is emitted.
- `0x282f5d0` and `0x5b6b930` (186 B, key `usdc_ntl_scale`): the value is written as a two-element array of an `f64`
  argument and the constant `0`; no source shape is established for the constant.

Reproduce

    python3 research/work-items/RE-009-node115-abci-owned-vec-fields/check.py --out SCRATCH
    python3 tools/run_tests.py --only tests/test_abci_config_readers_115.py

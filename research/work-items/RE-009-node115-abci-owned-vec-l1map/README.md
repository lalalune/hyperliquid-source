RE-009 (issue 3923): rmp-serde serialize_field of an L1Map field under the key h (6 functions, 2,037 B)
=====================================================================================================

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Static analysis only. The captured node was not executed.

**Result.** The probe compiles two `Compound::serialize_field::<M40H>` bodies that match six node functions: every
byte outside relocation fields is equal (`check.py`, `offline.log`). Relocation fields are masked and bound by
`harness.py` of `RE-009-node115-abci-config-readers`: each compiled symbol resolves to one node address per window.
Callee addresses come from the node, so this packet does not prove callee identity.

| Body | Node functions | Writer |
|---|---|---|
| 390 B | `0x293ff10`, `0x3d318d0`, `0x5aaf780` | owned `Vec<u8>` (`Serializer::new(Vec::new())`, with and without struct map: one body) |
| 289 B | `0x293fcb0`, `0x3d30c60`, `0x5aaeed0` | `&mut FallibleWriter` (`rmp_serde::to_vec` and `to_vec_named`: one body) |

Probe: `probe/` is the harness of `RE-009-i3923-abci-rmp-serde-wave12` (rustc 1.95.0, ThinLTO, 16 codegen units,
serde 1.0.229, rmp-serde 1.3.0, rmp 0.8.15 from `src/node-runtime/vendor`) with three additions: the field type
`M40H(L1Map<u64, BigVal<4>>)` written under the constant key `h`, and two owned-`Vec<u8>` writers `m3`/`m4`.

Observations (node 115)
- Each function writes the key as two immediate bytes (`0xa1`, `0x68` = fixstr `h`) when the struct-map flag is set,
  builds the `L1Map` iterator (VecDeque rows of 40 bytes: `lea rcx,[rcx+rcx*4]` times 8, or the BTreeMap range) and
  calls the map writer.
- The owned-writer copies read the flag at `[rsi+0x1b]`, the `&mut FallibleWriter` copies at `[rsi+0xb]`.
- Callers: `0x2928fd0`, `0x3c45ec0`, `0x5a2aa20` (owned) and `0x2928d10`, `0x3c466b0`, `0x5a2b210` (borrowed): three
  copies of one state writer per writer type. The part list labels of `0x5aaeed0` (TokenInfo::evm_contract) and
  `0x5aaf780` (SpotClearinghouse::ta2) are neighbour labels, not identities.

Inferred, not observed
- Key type `u64` and the 32-byte value `BigVal<4>` are stand-ins with the same row size; the value serializer is a
  separate call, so only its call site is compared. The owning struct and field meaning are not recovered.
- These are generic rmp-serde functions instantiated for node types, registered as `vendored-crates` dependency
  code, not first-party abci credit.

Reproduce

    python3 research/work-items/RE-009-node115-abci-owned-vec-l1map/check.py --out SCRATCH
    python3 tools/run_tests.py --only tests/test_abci_config_readers_115.py

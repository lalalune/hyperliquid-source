# RE-002 · MessagePack readers of EvmRpcConfig, AlertConfig, MedianStreamTracker and the perp UserState: 0x1740070, 0x17433f0, 0x4761d30, 0x18cee20, 0x1a212f0 and others

- Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses,
  exclusive ends. Components evm-rpc, transport, dex-registry and risk (the MedianStreamTracker readers now foundation and exchange, see the owner correction at the end).
- Claim status: the byte comparison is an observation. Type and crate names are inferred from field names and callers.
- Static analysis only. The captured binary is never executed, and the harness programs are compiled but not run.

## Result

Every body below is a complete FDE and is equal to the compiler output outside the compiler's own relocation fields. Every
relocation field is resolved in the target.

<!-- table -->

13 functions, 59083 bytes.

| Function | Bytes | Raw equal | Fields | Build | Function read |
|---|---:|---:|---:|---:|---|
| `0x173fb60..0x173fe26` | 710 | 674 | 10 | file | `visit_seq of EvmRpcConfig over a byte sequence, missing elements from the default record` |
| `0x1740070..0x17403c9` | 857 | 771 | 24 | file | `read_from_file::<EvmRpcConfig>: path expansion, .rmp or JSON` |
| `0x17433f0..0x1744966` | 5494 | 5159 | 87 | file | `<Deserializer<ReadRefReader<[u8]>>>::any_inner of EvmRpcConfig` |
| `0x183e180..0x183e70c` | 1420 | 1348 | 20 | state12 | `visit_seq of the perp clearinghouse's UserState over a byte sequence` |
| `0x18cee20..0x18d0249` | 5161 | 4828 | 86 | state12 | `<Deserializer<ReadRefReader<[u8]>>>::any_inner of MedianStreamTracker<Px>` |
| `0x19ada30..0x19aed18` | 4840 | 4505 | 87 | state12 | `<Deserializer<ReadRefReader<[u8]>>>::any_inner of MedianStreamTracker<f64>` |
| `0x1a212f0..0x1a23213` | 7971 | 7467 | 132 | state12 | `<Deserializer<ReadRefReader<[u8]>>>::any_inner of the perp clearinghouse's UserState` |
| `0x30f0ee0..0x30f2309` | 5161 | 4825 | 86 | state12 | `<Deserializer<ReadRefReader<[u8]>>>::any_inner of MedianStreamTracker<Px>` |
| `0x334d170..0x334e53d` | 5069 | 4735 | 85 | state16 | `<Deserializer<ReadRefReader<[u8]>>>::any_inner of MedianStreamTracker<f64>` |
| `0x4761d30..0x4762e7c` | 4428 | 4156 | 71 | alert | `<Deserializer<ReadRefReader<[u8]>>>::any_inner of AlertConfig (IP limiter alert)` |
| `0x4a426f0..0x4a44613` | 7971 | 7470 | 132 | state12 | `<Deserializer<ReadRefReader<[u8]>>>::any_inner of the perp clearinghouse's UserState` |
| `0x4b68980..0x4b69c68` | 4840 | 4505 | 87 | state12 | `<Deserializer<ReadRefReader<[u8]>>>::any_inner of MedianStreamTracker<f64>` |
| `0x4c17d60..0x4c19189` | 5161 | 4829 | 86 | state12 | `<Deserializer<ReadRefReader<[u8]>>>::any_inner of MedianStreamTracker<Px>` |

<!-- table -->

## Observations

- **EvmRpcConfig**. 0x17433f0 reads a map or sequence with the keys `max_concurrent_expensive_calls`, `expensive_call_time_limit`,
  `max_concurrent_get_logs_calls` and `get_logs_time_limit`. A missing key is not an error: the reader stores 16, 0.15, 16 and 5.0.
  Both time limits are refused with `invalid Duration` when they are negative or not finite. Its only caller 0x1740070 is the generic
  document reader (path expansion, `missing file: `, `.rmp` or JSON) that
  [RE-012-node115-ip-config-reader](../RE-012-node115-ip-config-reader/README.md) matched for the IP limiter.
- **AlertConfig**. 0x4761d30 reads one required key, `bucket_limit_mult_threshold`, an unsigned 64-bit number. It is the MessagePack
  branch of the IP limiter's document reader 0x47735e0.
- **MedianStreamTracker**. The keys are `v`, `m` and `b`. The field visitor 0x18b0dc0 maps an unknown key to its own case, and the
  reader then skips the value. The earlier model refused unknown keys, which is why these six functions were open.
- **UserState** of the perp clearinghouse. Keys `u`, `p`, `D`, `l`, `S` and `r`, all optional. `l` is a plain time with the default
  1970-01-01, not an optional time. [RE-007-node115-user-state-json](../RE-007-node115-user-state-json/README.md) found the same in
  the JSON reader 0x1e5b990.

## Implementation

- [types](harness/types/src/lib.rs) holds the two configuration records and instantiates each reader once. `any_num` of rmp-serde is
  never inlined, so with a first use in this lower crate the program calls it through the GOT, as #115 does. Compiled in one crate, the
  same source gives 6,114 bytes for EvmRpcConfig instead of 5,494.
- [model](harness/model/src/lib.rs) and [boundary](harness/boundary/src/lib.rs) are the document reader and its two opaque callees, taken
  from RE-012-node115-ip-config-reader.
- The state readers use the harness of [RE-002-node115-serde-family-b](../RE-002-node115-serde-family-b/README.md) with
  [state.patch](harness/state.patch): `MedianStreamTracker` without `deny_unknown_fields`, `UserState.l: Time`, and the four `UserState`
  records in modules of their own. The crate is split into 12 codegen units, the value RE-007-node115-user-state-json used, and
  into 16 for 0x334d170. The f64 reader has 4,840 bytes with 4 or 12 units and 5,069 with 8, 16 or 32, and the node holds both forms. With `l: Option<Time>` 0x1a212f0 is 10,281 bytes.
- [build.sh](build.sh): rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, v0 symbol names. Two builds in separate directories give
  identical bodies.
- [census.py](census.py) resolves each field from the target. Calls must land on one function start (or the import of the same
  name) per symbol, program and address region, GOT fields on a relocated slot, and constants, vtables and panic Locations must be equal.
- Controls: the check fails for a target shifted by one byte either way and for a single flipped bit outside the fields.

## Limits

- Equal bytes do not name the node's types. Callees with no own window get no credit here.
- The number of codegen units is a fitted build parameter, not evidence for the node's own setting.
- The same state build reproduces more functions that other workers have claimed or main already has, for example 0x1929ae0 and
  0x4b21510 (`UserStates`, 12,631 bytes each) and 0x1840820. They are left out.
- Unwind tables, final placement and the callers are outside this packet. No gate change.

## Reproduce

```sh
p=research/work-items/RE-002-node115-config-median-user-state-readers
make fde-index
bash $p/build.sh work/config-median-state
python3 -B $p/census.py --write work/config-median-state   # objects to census.json and bodies.bin, then recheck
python3 -B $p/census.py                                    # recheck only
```

Owner correction (2026-12-24, dex-registry lead, #3920): the MedianStreamTracker readers 0x18cee20 0x19ada30 0x30f0ee0 0x4b68980 0x4c17d60 (rmp any_inner), 0x40d4800 (JSON) and the family_b visitors 0x186ce80 0x48414c0 move from dex-registry to foundation, and 0x334d170 to exchange. Each direct caller lies in a registered window of that component: the L1Map<ReferenceOracleKey, MedianStreamTracker> visitors and tuple visitors (foundation; 0x40d4800 from the foundation ValidatorL1StreamTracker JSON reader 0x4029300) and the exchange ValidatorL1StreamTracker decoder 0x3387290 (0x334d170). The sibling visitors 0x186cbb0/0x4841730, the expecting functions and the JSON readers 0x1e9c640/0x1ed02e0/0x3ffdde0 were already foundation. Bytes, bodies and relocations are unchanged; the rows are in RE-001-node115-function-owners/moved-windows.tsv.

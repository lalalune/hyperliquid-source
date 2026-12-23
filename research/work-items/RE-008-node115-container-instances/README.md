# RE-008: leg maps and container instances of node #115

## Question and scope

Target: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Related issue: #3906.

Which source shape gives the three-copy MessagePack readers at `0x17e6120` / `0x2f793e0` / `0x47c2fe0`
(3,433 bytes each), and which other uncompared readers are container instances of record types that the
repository already models? Static analysis only; the captured node was never run.

## Result

`census.json` lists 10 complete FDE ranges, 15,113 bytes, that equal independently compiled Rust outside the
relocation fields. 14,304 bytes are equal in the raw comparison. No other window covered them before.

| Reader | Bytes | Addresses |
| --- | ---: | --- |
| MessagePack newtype read of `LegMap<ReserveLegState>` | 3,433 | `0x17e6120` `0x47c2fe0` |
| MessagePack newtype read of `LegMap<UserTokenLegState>` | 2,842 | `0x17f0d00` `0x47ce680` |
| pair (`u32`, sub-account), byte-buffer `visit_seq` | 384 | `0x18245a0` `0x2fa8920` `0x47f5e60` |
| JSON `next_value_seed` of `LegMap<UserTokenLegState>` | 222 | `0x1dbb890` `0x3f4b700` |
| JSON `next_element_seed` of (`User`, `AbstractionCounters`) | 967 | `0x1dea5f0` |

The same build reproduces these readers too. They are not credited here:

- registered first by `RE-001-node115-foundation-leg-map-pair`: the third copies `0x2f793e0` and `0x2f69630`;
- registered first by `RE-008-node115-p02-px-level-pairs` and the fam-a packets: the (`NonZero<i64>`, book level) pair and the
  `L1Map<User, book user state>` rows `0x59c80f0` `0x59c87e0`;
- held by another worker: `0x1f91a70` (`InvalidRequest`), `0x26892a0` `0x38a7ee0` `0x58c99e0` (`Vec<PerpDex>`) and
  `0x4820aa0` (`BTreeSet<Oid>`).

## Observations

- The leg map reader treats its outer newtype as holding one 64-byte element in the extension-type branch, not two
  legs. That is the shape of a newtype around another newtype. A one-level `LegMap<T>([T; 2])` gives a different
  body; `LegMap<T>(EnumMap<T>)` with `EnumMap<T>([T; 2])` gives the exact body for both leg states, in all six copies (four credited here).
- The target spells `LegMap` in the newtype-name operand (`0x616c10`).
- `operand_check` found no mismatch in any constant, jump table, code or relocated-data operand of the 10 rows.

## Inferences

- `EnumMap` is a stand-in name. No operand names the inner newtype.
- Element types fix layout and field order, not identity. The key type (margin-table id) stands for any newtype of the
  same width; another one gives the same code.
- No row is credited to a first-party domain component: all are `foundation` with the published crate as dependency.

## Controls

- Positive: two clean builds in different directories reproduce every row (`--verify --rebuild`).
- Negative: `--verify` flips one unmasked byte of every row and requires the comparison to fail. The same
  harness built with the one-level leg map of `RE-008-fam-a-order-decoders` reproduces none of the six leg map copies,
  while the unrelated readers `0x1a343f0` and `0x1f91a70` still match.
- Boundary: every row starts and ends at a complete `.eh_frame` FDE, and the harness symbol has the same size.

## Reproduce

```sh
export CARGO_TARGET_DIR=$PWD/work/container-instances CARGO_INCREMENTAL=0
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
(cd research/work-items/RE-008-node115-container-instances/harness && cargo +1.95.0 build --release --offline --features mass)
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet research/work-items/RE-008-node115-container-instances \
  --verify --rebuild work/container-instances/release/deps
python3 tools/run_tests.py --only tests/test_node115_container_instances.py
```

`select_windows.py OBJDIR` writes `census.json` and `bodies.bin`: it runs the shared census with explicit attribution
rules for the jsonrpsee record and for `serde_json` access methods.

The final link of the harness binary fails because its allocator archive is not built. The comparison only reads the
post-ThinLTO objects, which exist by then.

The harness is the `state` crate of `RE-008-fam-a-order-decoders` with two changes: the inner leg map newtype in
`l/src/exch.rs`, and `l/src/mass.rs` (feature `mass`), which instantiates the containers.

## Gaps

- Call targets are checked to be function starts of the target. They are not proved to be the same callee.
- Callers and the containing record fields of these readers were not mapped here.

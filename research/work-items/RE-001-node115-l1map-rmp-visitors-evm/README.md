# RE-001 #3906 · MessagePack visitors of `L1Map` over the EVM state types

Component `foundation` (the `L1Map` visitor of the base crate). Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; no node execution.

## Question

RE-005-i3912-l1map-rmp-visitors found that the `L1Map` visitors at `0x596…–0x59c…` take their row vector from a
helper in another module. The EVM decoder harness of [RE-011-alt-evm-decoders](../RE-011-alt-evm-decoders/README.md)
allocates the vector inline. Does the same change reproduce the EVM-typed visitors of that range?

## Implementation

`harness/` is the RE-011 harness with two changes (the full `diff -r` is in [offline.log](offline.log)):
`l/src/prealloc.rs` copied from RE-005, and both visitors of `state::L1Map` taking their vector from
`crate::prealloc::rows_with_hint`. `visitors.py` is the RE-005 script, reading the crate name from `plan.json`
and accepting the `state::` module path. It skips every extent already registered and checks every operand.

## Result

| Window | Bytes | Raw-equal bytes | Compiled instance |
| --- | ---: | ---: | --- |
| `0x596a310` | 935 | 893 | `Rows<Uint<256, 4>, FixedBytes<32>>::visit_map` over rmp `MapAccess` |
| `0x5983b50` | 979 | 921 | `Rows<Address, Vec<(Time, TransactionSigned)>>::visit_map` over rmp `MapAccess` |
| `0x59abe70` | 719 | 665 | `Rows<Address, Vec<(Time, TransactionSigned)>>::visit_seq` over rmp `SeqAccess` |
| total | 2,633 | 2,479 | 3 bodies |

All three are newly registered (`node115-l1map-rmp-evm-*`, shard `foundation-l1map-rmp-visitors-evm.json`).
The bytes that differ are relocation fields, which stay masked. In the same build 93 other matching visitor extents
were already registered by earlier packets and are skipped; these three were not registered before.

## Limits

- Each window has one direct callee of another compiled size (`callee_sizes` in `census.json`), so drop glue or
  value types are stand-ins of the same layout. The owner table gives these three only weak rules (`lead`); they are
  credited to `foundation` as the base-crate `L1Map` visitor, like the 156 windows of RE-005.
- `0x596a310` and `0x5983b50` are on other part lists; they come out of the same build and the same cause.
- No gate changes.

## Replay from the repository root

```sh
N=research/work-items/RE-001-node115-l1map-rmp-visitors-evm
export CARGO_TARGET_DIR=$PWD/work/target-l1map-evm RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
(cd $N/harness && cargo +1.95.0 build --release --offline --locked)
python3 $N/visitors.py --verify --rebuild $CARGO_TARGET_DIR/release/deps
python3 -m unittest tests.test_l1map_rmp_visitors_evm_115
```

Needs pyelftools and binutils. MIT.

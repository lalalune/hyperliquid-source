# RE-008 · Staking state decoders through MessagePack (#3928)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
RE-008-node115-staking-state-field-visitors left open which functions call
the field matchers and what value types they decode. This packet answers it
for `Delegations` and reproduces the whole decoder.

## Observations

* 0x1ad4790, 0x31fa240 and 0x4b893c0 are 7,929-byte instances of rmp-serde
  1.3.0 `Deserializer<ReadRefReader<[u8]>>::any_inner` with the derived
  `Delegations` visitor (`visit_seq`, `visit_map`, key matching, missing and
  duplicate field errors) inlined. A plain `#[derive(Deserialize)]` record
  gives the same bytes outside recorded relocation fields.
* The body fixes the value layouts. Map entries of `user_to_delegations` have
  stride 56 and hold a nested map whose entries have stride 48. Entries of
  `validator_to_state` have stride 64, so the value there is the two-field
  `ValidatorState { total_delegated, delegator_to_epoch_delegation }`, not
  the three-field record of the same name. Using the latter gives stride 96
  and a 7,888-byte body with different code.
* Both maps are the 32-byte ring-or-tree `L1Map`. Its decoder passes
  `is_human_readable` as the allow-bytes argument, which is what
  `if human_readable { deserialize_any } else { deserialize_seq }` compiles to.
* Map keys are a newtype around the 20-byte address, not the address itself.
  The key decoder is reached through `deserialize_newtype_struct`.
* The `L1Map` visitor is reproduced for six entry layouts, `visit_seq` and
  `visit_map`. It collects entries into a `Vec` with serde's 1 MiB
  preallocation bound, hands them to a constructor that may refuse them, and
  reports "duplicate key" on refusal.
* The same build reproduces `(T, T)`, `Vec<T>`, `Option<T>` and address-keyed
  decoding, drop glue, sorting and B-tree bulk building for these layouts.

## Comparison

`census.py` compares every post-ThinLTO function of at least 96 bytes with every
complete #115 unwind range of equal length. A pair is kept only if all bytes
outside recorded PC32, PLT32 and GOTPCREL fields agree and each masked field
passes an operand check against the target: string and 16-byte constants have
equal content, jump-table arms have equal offsets, calls land on function
starts, and references to relocated tables land in relocated data.

<!-- table -->
| Attribution | Windows | Bytes | Raw-equal bytes |
|---|---:|---:|---:|
| vendored-crates | 71 | 179,292 | 170,673 |
| foundation | 85 | 52,608 | 48,936 |
| staking | 3 | 23,787 | 22,530 |
| rust-core | 159 | 23,107 | 19,884 |
| rust-alloc | 30 | 12,332 | 11,395 |
| Total | 348 | 291,126 | 273,418 |
<!-- /table -->

First-party credit requires one of the record's own names, or "duplicate key"
for the `L1Map` visitor, among the equal constants. Everything else is
dependency-tagged, including generic code
instantiated with the staking types.

## Inference and limits

* Field names come from the target. `UserDelegation` field names are not
  recovered; only its 24-byte size and lack of drop glue are used.
* For dependency-tagged windows the harness types are layout stand-ins. Equal
  code does not identify the type arguments used by the node.
* The `L1Map` constructor (453 bytes at 0x2da8f90) is three bytes longer here
  in context, and the hexadecimal address decoder is 2,083 bytes against
  2,078. `ValidatorState` (6,225 against 5,835) and `EpochDelegation` (6,149
  against 5,604) decoded on their own also differ. None of these is registered.
* Relocation fields stay masked. No window is claimed raw-equal unless it has
  no differing field. No gate changes.

## Replay from the repository root

```sh
p=research/work-items/RE-008-alt-state-decoders
export CARGO_TARGET_DIR=$PWD/work/target-alt-state RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
(cd $p/harness && cargo +1.95.0 build --release --offline --locked)
python3 $p/census.py --verify --rebuild $CARGO_TARGET_DIR/release/deps
python3 -B -m unittest -v tests/test_alt_state_decoders_115.py
```

Needs pyelftools and binutils c++filt. No captured program is executed.

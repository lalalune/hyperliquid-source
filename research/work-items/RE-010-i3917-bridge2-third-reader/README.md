# RE-010 #3917: third `Bridge2` MessagePack reader, 0x30f5f90 and 0x2f84690

Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison; neither ELF is executed.

## Result

| FDE | Bytes | Raw equal | Relocation fields | Function |
|---|---:|---:|---:|---|
| `0x30f5f90..0x30fab79` | 19,433 | 18,285 | 291 | `rmp_serde::Deserializer<ReadRefReader>::any_inner` for the derived `Bridge2` visitor, `visit_map` inlined |
| `0x2f84690..0x2f85665` | 4,053 | 3,777 | 77 | derived `Bridge2` `visit_seq` over the byte `SeqDeserializer`, called by the first at +0x762 |

Both are equal outside relocation fields in one build. `RE-008-alt-bridge-records` matched the other two copies of
this reader pair and listed these two as open. The record model, crates and flags are that packet's; the harness
here differs in one place, the maps that `bridge::run` walks by value.

## What was missing

Observation. Where the earlier build calls `<BTreeMap<K, V> as Drop>::drop`, #115 has:

* `finished_deposits_data` (`EthEventId` → `FinishedDeposit`): 0x2f84690 inlines the drop loop at +0xa08..+0xab3,
  around one call of the 938-byte `IntoIter::dying_next` 0x390f750. 0x30f5f90 +0x294b and +0x42e2 call a 139-byte drop.
* `finished_withdrawal_to_time` (`UserNonce` → `Time`): 0x30f5f90 +0x2814 calls a 139-byte drop, and the drop of the
  previous value in the map loop, dead code there, is gone.
* `dvs` (`CValidator` → `DepositStats`): 0x30f5f90 +0x8b6, +0x2899 and +0x4292 call an 849-byte drop.

Inference. A 139-byte drop has `dying_next` out of line, an 849-byte one has it inlined. rustc keeps it out of line
when the map type has a second by-value consumer. So the node's code generation around this reader had such a consumer
for the first two maps and none for the third. The harness's `walk` gives the first two one each and no longer
gives one to `dvs`. The walks are a build device; which node function consumes those maps is not established here.
Five units and four units both give the two sizes (`offline.log`); the packet uses five.

## Checks

`census.py` runs the operand check of `RE-008-alt-state-decoders/census.py` with the `&str` source added by
`RE-008-alt-bridge-records/census_str.py`: direct callees and GOT functions must be FDE starts, constants must have
equal bytes, and all jump-table arms must reach the same labels. First-party credit comes from the field names among the
equal constants. `--verify` also rejects a flipped byte in each body. Two clean builds agree.

## Limits

* Callee bodies are not part of these two windows, and some have another size in this harness: the five
  `VoteTrackerInner` drops are 130, 138 and 144 bytes here against 321, 333 and 342 at the called addresses, where the
  map drop is inlined, `BridgeReserve`'s `deserialize_enum` is 513 against 546 (0x2f38360), and one
  `next_element` is 237 against 143. The targets have their own windows from other builds.
* The five-unit setting reproduces how helpers share units for this pair. It is not a claim about the node's setting.
* Field and type names follow `RE-008-alt-bridge-records`, with its limits. No gate changes.

## Reproduce from the repository root

```sh
p=research/work-items/RE-010-i3917-bridge2-third-reader
export CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$PWD/work/t-third RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
(cd $p/harness && cargo +1.95.0 build --profile units5 --offline --locked)
python3 -B $p/census.py --verify --rebuild work/t-third/units5/deps
python3 -B tools/run_tests.py --only tests/test_bridge2_third_reader_115.py
```

`--write OBJDIR` reselects the windows and `--register` files them.

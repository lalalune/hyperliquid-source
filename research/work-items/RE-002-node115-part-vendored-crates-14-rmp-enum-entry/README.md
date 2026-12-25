# RE-002 · Three more MessagePack enum readers of the state decoder (#11389)

Static Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, ends exclusive.

Question: which build gives the three readers `0x2f34460`, `0x2f3c1b0` and `0x2f39250` that
[RE-002-node115-part-vendored-crates-14-rmp-enum-readers](../RE-002-node115-part-vendored-crates-14-rmp-enum-readers/) left open?

## Result

All three are `<&mut rmp_serde::Deserializer<ReadRefReader<[u8]>> as Deserializer>::deserialize_enum` from rmp-serde 1.3.0.
They match two compiled bodies outside relocation fields (3 functions, 2,088 bytes, 1,976 raw-equal) and are newly registered
in `research/byte-windows/dep-vendored-p14-rmp-enum-entry.json` as `vendored-crates` (component `foundation`, as in the
earlier packet). `offline.log` has the commands and their output.

| Target | Bytes | Map-path visitor call | Harness type of the same shape |
| --- | ---: | --- | --- |
| `0x2f34460` | 702 | `0x41fded0` (`book::Entry<T>` visit_enum, registered) | `fam_a_decode::book::Entry<T>` |
| `0x2f3c1b0` | 702 | `0x41fe090` (`book::Entry<T>` visit_enum, registered) | same body as `0x2f34460` |
| `0x2f39250` | 684 | `0x3bd2c00` (`DelayedActionBroadcaster` visit_enum, registered) | `DelayedActionBroadcaster` in `broadcaster.rs` |

## Observations

* The map path of each reader calls the visitor named in the table. The visitor windows are registered by
  `RE-002-node115-harness-rematch-05` (built from the `RE-008-fam-a-order-decoders/state` harness) and `RE-001-node115-evm-broadcaster`.
* Build `famstate`: the `RE-008-fam-a-order-decoders/state` harness unchanged except for `keep.rs` (copied from the earlier
  packet) and one call to it. Build `famstate-broadcaster` also appends `broadcaster.rs` to its `votes` module.
  rustc 1.95.0, opt-level 3, overflow checks, thin LTO, 16 codegen units, `--target x86_64-unknown-linux-gnu` with
  `-C linker=true` (the harness does not link here: it expects jemalloc and shim symbols; only the objects are compared).
* Control (`--plain`, no `keep.rs`, no `broadcaster.rs`): none of the three matches, the `io::Error` drop glue has 206 bytes
  instead of 209, and the compiled `deserialize_enum` sizes do not include 684 or 702.
* The broadcaster reader of `RE-001-node115-evm-broadcaster` (its own small probe crate) is 599 bytes. The same probe with
  `keep.rs` appended gave 641 bytes and a 141-byte glue (scratch run, not logged). Only inside the fam-a state library did the
  reader reach 684.
* The 32 relocated operands are recorded, not compared. The stored bodies have no literal constants or jump tables, so there are
  three negative controls (flipped byte, rehashed flipped body, short extent), all refused.

## Inference and limits

* `broadcaster.rs` uses `Hash32` for the 32-byte payload where #115 has `alt_evm_primitives::FixedBytes<32>` (variant names
  `Evm`, `Broadcaster` as read by RE-001-node115-evm-broadcaster). Size and alignment agree, and the payload readers are
  called from the separate visitor, not from the reader compared here. The label therefore names the harness type of the same shape.
* Why the node keeps the pointer form of the drop glue is still inferred (see the earlier packet); `keep.rs` is a stand-in.
* No gate changes.

## Replay

```sh
p=research/work-items/RE-002-node115-part-vendored-crates-14-rmp-enum-entry
python3 $p/packet.py                                  # stored bodies, operands, negative controls
python3 $p/packet.py --rebuild work/p14-enum-entry    # compiles both builds and compares again (about 5 minutes)
python3 tools/run_tests.py --only tests/test_vendored_p14_rmp_enum_entry_115.py
```

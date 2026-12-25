# RE-002 · tokio 1.53.1 chan::Tx::drop with close inlined (part vendored-crates-14, #11389)

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static reads of the node and compiler output only; no node or probe binary was run.

## Result

Four complete .text FDEs, newly registered in
[fp-p14-tokio-tx-drop.json](../../byte-windows/fp-p14-tokio-tx-drop.json), match the rebuilt bodies
outside their relocation fields (4 fields each). Owner table: `crate:tokio` (rule crate-location);
registered as component foundation, dependency vendored-crates, like the existing
[574-byte sender drops](../RE-002-node115-tokio-mpsc-senders-link/).

| target | bytes | raw-equal | slot size (block alloc) | tx_count offset |
|---|---:|---:|---:|---:|
| 0x2cdacc0 | 581 | 565 | 24 (0x320) | chan+0x1f0 |
| 0x2cdaf10 | 581 | 566 | 40 (0x520) | chan+0x1c8 |
| 0x2cdb160 | 581 | 565 | 88 (0xb20) | chan+0x1c8 |
| 0x2cdb3b0 | 581 | 564 | 8 (0x120) | chan+0x1c8 |

Total 2,324 bytes, 2,260 raw-equal, every byte outside relocation fields equal
([records.json](records.json), [bodies.bin](bodies.bin), [offline.log](offline.log)).
The 16 relocation operands are recorded, not checked against target data (no constants or jump tables).

## Observations

* Each body decrements tx_count; on the last sender it runs list::Tx::close inline (fetch_add on the tail
  index, block walk with `pause`, allocation of a 32-slot block through the allocator GOT slot, the
  TX_CLOSED bit 0x200000000 in ready_slots) and wakes rx_waker through `jmp [rax+8]`.
* Callers are consensus drop glue (for example Counted<UnboundedSender<..>> drops at 0x2a96ba0 and
  0x2ab96c0), which release the Arc themselves; so the function is an out-of-line Tx::drop.
* The existing 574-byte variant (0x14e37d0, 0x16fbbc0) lacks three `lea rax,[rcx+0x300]` (block start
  pointer) instructions. They appear when close is inlined at the default inline threshold. A one-unit
  build inlines close but also folds Tx::drop into drop_in_place<Sender> (636 B).

## Build and limits

[harness](harness/): rustc 1.95.0, tokio 1.53.1, tikv-jemallocator 0.6.0, thin LTO, overflow checks,
codegen-units=2, `-C save-temps`. The payloads are u64/u32 arrays of the target slot size; the real
payload types are not established. The filler functions in main.rs are a build device: they enlarge
the root codegen unit so that chan::Tx::drop (External) and list::Tx::close (Internal) share a unit
while the sender-holder drop glue is in the other one. The placement was read from a diagnostic
`-Zprint-mono-items` build (RUSTC_BOOTSTRAP=1, not part of the recipe). Control
(`packet.py --rebuild DIR --plain`): moving the filler into its own module changes the partition and
none of the four targets matches. Nothing is claimed about the unit layout of the node build.

## Replay

```sh
p=research/work-items/RE-002-node115-part-vendored-crates-14-tokio-tx-drop
python3 $p/packet.py                            # stored bodies against the node, negative controls
python3 $p/packet.py --rebuild NEWDIR           # rebuild; must equal the stored bodies (cargo cache)
python3 $p/packet.py --rebuild NEWDIR --plain   # control build
python3 tools/run_tests.py --only tests/test_vendored_p14_tokio_tx_drop_115.py
```

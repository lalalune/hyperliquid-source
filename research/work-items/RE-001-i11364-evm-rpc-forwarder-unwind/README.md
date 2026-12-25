# RE-001 #11364 · evm-rpc forwarder drop glue: unwind metadata

Refs #3922 (evm-rpc) and #11364 (unwind records). Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. New code is MIT. No gate change.

## Result

The 15 functions of [RE-011-i3922-forwarder-response-drops](../RE-011-i3922-forwarder-response-drops/README.md)
(hyper 0.14 / http 0.2 / futures-channel / h2 / tokio drop glue reached from the eth_sendRawTransaction
write forwarder 0x17480e0, all dependency code) have the same unwind metadata in a rebuild of that
packet's harness as in #115:

- 15 of 15 FDEs equal after masking the PC-begin, CIE-pointer and LSDA-pointer fields;
- all 15 use CIE 0x103d604 (zPLR), equal after masking the personality pointer;
- 15 of 15 LSDAs raw equal, 536 B in all, none with relocations.

Each record is tied to the object function whose section bytes equal the committed rebuilt body
(`bodies.bin`). Several bodies appear in more than one codegen unit. For 14 records every copy is equal;
for 0x174d2a0 (the `to_bytes` future drop) one of its two copies has another CFA program and the other one
is equal. The row keeps the equal copy and records both counts (`object_copies`, `copies_equal`).

Negative controls: a one-byte flip of each target FDE outside the masks, and the FDE of another record of a
different size, are both rejected (30/30).

## Reproduce

Linux x86-64 with rustc 1.95.0 and the locked crates of the source packet (registry access only for the fetch).

```sh
python3 research/work-items/RE-001-i11364-evm-rpc-forwarder-unwind/unwind.py
python3 tools/run_tests.py --only tests/test_evm_rpc_i11364_forwarder_unwind_115.py
```

`unwind.py` runs the source packet's build (`cargo +1.95.0 rustc --locked --release --bin h174d300 -- -C
save-temps`) into a temporary target directory and compares with the comparison code of
[RE-001-i11364-evm-rpc-batch4-unwind](../RE-001-i11364-evm-rpc-batch4-unwind/unwind.py). `--build DIR` reuses an
existing target directory. [offline.log](offline.log) is the raw output of one full run; a second independent
build reproduced `measurements.json` byte for byte. Nothing built is executed, and neither is the node.

## Not shown

No relocation fields of the FDEs (PC-begin, LSDA pointer) are compared: they are linker output. The windows
of the function bodies are registered by the source packet, not here.

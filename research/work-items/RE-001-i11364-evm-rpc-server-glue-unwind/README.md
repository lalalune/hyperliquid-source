# RE-001 #11364 · evm-rpc jsonrpsee server glue: unwind metadata

Refs #3922 (evm-rpc) and #11364 (unwind records). Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. New code is MIT. No gate change.

## Result

The 19 functions of [RE-011-i3922-jsonrpsee-server-glue](../RE-011-i3922-jsonrpsee-server-glue/README.md)
(the evm-rpc method closures registered with jsonrpsee, the eth_feeHistory request poll, three
`RpcModule::new` instances and two `ParamsSequence` readers; 18,772 B of code) have the same unwind metadata
in a rebuild of that packet's harness as in #115:

- 19 of 19 FDEs equal after masking the PC-begin, CIE-pointer and LSDA-pointer fields;
- all 19 use CIE 0x103d604 (zPLR), equal after masking the personality pointer;
- 19 of 19 LSDAs raw equal, 1,204 B in all, none with relocations.

Each record is tied to the object function whose section bytes equal the committed rebuilt body
(`bodies.bin`). Where a body occurs more than once (the three U64 closures without params share one body;
two `RpcModule::new` instances share one), every object copy is compared, and here all copies are equal.
Because those records share a body, they are checked against the same rebuilt FDE and LSDA, each against its
own #115 record.

Negative controls: a one-byte flip of each target FDE outside the masks, and the FDE of another record of a
different size, are both rejected (38/38).

## Reproduce

Linux x86-64 with rustc 1.95.0 and the vendored crates of the source packet (offline build).

```sh
python3 research/work-items/RE-001-i11364-evm-rpc-server-glue-unwind/unwind.py
python3 tools/run_tests.py --only tests/test_evm_rpc_i11364_server_glue_unwind_115.py
```

`unwind.py` runs the source packet's build (`RUSTFLAGS='-C save-temps' cargo +1.95.0 build --offline --locked
--release --target x86_64-unknown-linux-gnu`, about three minutes) into a temporary target directory, reads the
post-LTO `app-*.rcgu.o` objects and compares with the comparison code of
[RE-001-i11364-evm-rpc-batch4-unwind](../RE-001-i11364-evm-rpc-batch4-unwind/unwind.py). `--build DIR` reuses an
existing target directory. [offline.log](offline.log) is the raw output of one full run; a second independent
build gave the same `measurements.json`. Nothing built is executed, and neither is the node.

## Not shown

Relocated FDE fields (PC-begin, LSDA pointer) are linker output and are not compared. The code windows are
registered by the source packet, not here.

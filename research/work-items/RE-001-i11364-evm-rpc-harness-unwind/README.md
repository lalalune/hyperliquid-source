# RE-001 · #11364 / #3922 · Unwind metadata of the evm-rpc server-macro harness

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Lead lane of evm-rpc. Question: do the 110 functions that the
[server-macro harness](../RE-011-i3922-evm-rpc-server-macro/README.md)
places on node #115 (72,271 code bytes; windows owned by evm-rpc 44,
14 of them first-party, and foundation 66, all 66 dependency-tagged)
also reproduce their exception metadata?

## Result

| Record | Compared | Equal |
| --- | ---: | --- |
| FDE | 110 | 102 after masks; 8 more after masks once trailing `DW_CFA_nop` padding is dropped |
| CIE (two: 64 `zPLR`, 46 `zR`) | 110 bindings | 110 after masks |
| LSDA | 64 (3,452 bytes) | 63 raw |

Masks as in the [batch-4 unwind packet](../RE-001-i11364-evm-rpc-batch4-unwind/README.md):
FDE CIE pointer, initial location and (with `L`) LSDA pointer; CIE
personality pointer. No LSDA has relocations.

Observations:

- The 8 padding cases differ in record length by 4 bytes, in both
  directions (target 20/88/84/84/72/84/20/84 against rebuilt
  24/84/80/88/76/88/24/88). Inference, not tested: the linker re-pads
  `.eh_frame` records. Their call-frame programs are equal.
- 0x2a315b0 (registered as `const_hex::encode_inner`, a copy of
  0x1454dc0 whose 387 code bytes differ only in 48 bytes of rel32
  fields) has a different call-site table: in #115 calls in
  [0x80, 0x144) have no landing pad, in the rebuild (and at 0x1454dc0)
  they unwind to the pad at 0x16a. So at least one callee of 0x2a315b0
  is a different function from that of 0x1454dc0 (one that cannot
  unwind). Its code window reuses the 0x1454dc0 body.

## Method

[unwind_all.py](unwind_all.py) runs the server-macro build.sh into a
new temporary directory (or reuses `--build-root DIR/PACKET`), reads
every post-LTO ELF object with `.eh_frame`, and for each record of the
packet `records.json` compares FDE, CIE and LSDA with
`compare_one` of the batch-4 unwind packet. Functions are bound to
object symbols by the exact symbol name in the packet `objects.json`.

## Reproduce

    python3 research/work-items/RE-001-i11364-evm-rpc-harness-unwind/unwind_all.py
    python3 tools/run_tests.py --only tests/test_evm_rpc_i11364_harness_unwind_115.py

[offline.log](offline.log) is a run that rebuilt the harness;
[measurements.json](measurements.json) holds every record.

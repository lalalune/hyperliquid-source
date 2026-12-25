# RE-001 · #11364 / #3922 · Unwind metadata of the evm-rpc harness packets

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Lead lane of evm-rpc. Question: do the 126 functions that nine evm-rpc
harness packets place on node #115 also reproduce their exception
metadata? The bulk is the
[server-macro harness](../RE-011-i3922-evm-rpc-server-macro/README.md)
(110 functions, 72,271 code bytes; windows owned by evm-rpc 44, 14 of
them first-party, and foundation 66, all dependency-tagged); the other
eight packets add 16 functions.

## Result

| Packet | Functions | FDE equal after masks | + equal once padding dropped | LSDAs raw equal |
| --- | ---: | ---: | ---: | ---: |
| server-macro | 110 | 102 | 8 | 63 of 64 (3,452 B) |
| register-error-debug | 1 | 1 | 0 | none |
| log-bloom-filters | 5 | 4 | 1 | 3 of 3 (80 B) |
| json-from-str | 2 | 2 | 0 | 2 of 2 (40 B) |
| method-map-insert | 3 | 2 | 1 | 1 of 1 (36 B) |
| tokio-timeouts | 2 | 2 | 0 | 2 of 2 (80 B) |
| url-query-drop | 1 | 1 | 0 | none |
| tcp-connect-drop | 1 | 1 | 0 | none |
| fxhash-str | 1 | 0 | 1 | none |
| total | 126 | 115 | 11 | 71 of 72 (3,688 B) |

All 126 CIE bindings are equal after masking the personality pointer.
Masks as in the [batch-4 unwind packet](../RE-001-i11364-evm-rpc-batch4-unwind/README.md):
FDE CIE pointer, initial location and (with `L`) LSDA pointer; CIE
personality pointer. No LSDA has relocations.

Observations:

- The 11 padding cases differ in record length by 4 bytes, in both
  directions (for example 20 against rebuilt 24 at 0x143e6a0, 88
  against 84 at 0x1451b50; all lengths are in measurements.json).
  Inference, not tested: the linker re-pads `.eh_frame` records. Their
  call-frame programs are equal.
- 0x2a315b0 (registered as `const_hex::encode_inner`, a copy of
  0x1454dc0 whose 387 code bytes differ only in 48 bytes of rel32
  fields) has a different call-site table: in #115 calls in
  [0x80, 0x144) have no landing pad, in the rebuild (and at 0x1454dc0)
  they unwind to the pad at 0x16a. So at least one callee of 0x2a315b0
  is a different function from that of 0x1454dc0 (one that cannot
  unwind). Its code window reuses the 0x1454dc0 body.

## Method

[unwind_all.py](unwind_all.py) runs each packet build.sh into a new
temporary directory (or reuses `--build-root DIR/PACKET`), reads every
post-LTO ELF object with `.eh_frame`, and for each record of the packet
`records.json` compares FDE, CIE and LSDA with `compare_one` of the
batch-4 unwind packet. Functions are bound to object symbols by the
exact symbol name in the packet `objects.json`.

## Reproduce

    python3 research/work-items/RE-001-i11364-evm-rpc-harness-unwind/unwind_all.py
    HL_UNWIND_REBUILD=1 python3 tools/run_tests.py --only tests/test_evm_rpc_i11364_harness_unwind_115.py

The rebuild test takes about 15 minutes (nine cargo builds), so it runs only with HL_UNWIND_REBUILD=1;
without it the test checks the manifest and measurements.json.

[offline.log](offline.log) is a run that rebuilt all nine harnesses;
[measurements.json](measurements.json) holds every record.

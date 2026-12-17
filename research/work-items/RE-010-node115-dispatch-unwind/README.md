# RE-010 #3924: unwind records of all 105 action-dispatch FDEs

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static parsing.

The component has 105 FDEs (138,081 text bytes): 5 core, 92 handlers, 5 admission
helpers and 3 callers, as listed in the [closure packet](../RE-010-node115-action-dispatch-closure/README.md).
Their text windows already match. Only some of those packets also compared CFI or
exception tables. This packet compares both for every FDE.

## Result

| Item | Compared | Equal |
|---|---:|---:|
| FDEs with a rebuilt object of the same text | 105 | 105 |
| CIE, with the personality pointer resolved separately | 105 | 105 |
| CFI bytes after the FDE header and augmentation | 6,807 | 6,807 |
| Exception tables (4,300 bytes) | 100 | 100 |

- No exception table contains a relocation, so all 4,300 bytes are compared literally.
- Five FDEs have no table in the object or in the node: 0x2a8ab70, 0x2bdb5b0,
  0x36c30f0, 0x3ed25b0 and 0x4717440.
- All 100 tables use the CIE whose personality slot 0x64efa28 relocates to 0x5cad7b0.
  The object names `DW.ref.rust_eh_personality` there.
- The object FDE has four more trailing zero bytes (`DW_CFA_nop`) than the node for
  0x2bda7c0, 0x2c202b0, 0x2c206b0 and 0x2c69220. They are recorded in `trailing_nops`
  and are not counted in the 6,807 bytes.

## Router difference

The three routers matched in text while their exception tables did not. In the node the
clean-up range covers the end clock and the subtraction call after it. The harness
subtraction always returned `Ok`, so rustc treated it as unable to unwind and ended the
range after the clock. Central router rows, relative to 0x2bda7c0:

| Build | Start | End | Pad |
|---|---:|---:|---:|
| router-mode-guard | 0x9af | 0x9b9 | 0xa4c |
| Node, and this build | 0x9af | 0x9f4 | 0xa4c |

[build.py](build.py) compiles the router-mode-guard source with only that helper replaced by
[unwind/elapsed.rs](../RE-010-node115-dispatch-switches/unwind/elapsed.rs), which was written
for the earlier, 120 bytes shorter routers. Text and tables then both match for 0x2bda7c0,
0x2bdbaa0 and 0x55f99b0. The helper stands in for 0x5c84210. Its own body is not claimed here.

## Method

`build.py` runs the existing packets' compile steps and keeps every object. Rust sources and
flags are theirs, including the LLVM options some of them need. `verify.py` accepts an object
function only if its extent and every byte outside ELF relocations equal the node. It then reads
the linked FDE through `.eh_frame_hdr` and compares the CIE, CFI and table.
[records.json](records.json) holds the rebuilt bytes, the source packet and linked addresses.

Several packet verifiers end with `records.json differs` outside their original build path. In the
18 `--probe` packets that were diffed, only `.llvm.<number>` symbol suffixes changed. `build.py`
tolerates that message alone, and the text comparison here does not depend on it.

## Limits

- Where several objects match one FDE, the first is recorded.
- Order and padding of the linked `.gcc_except_table` and `.eh_frame` sections are not compared.
- Relocated text operands, jump tables and static data belong to the text packets. Some of those
  operands are still masked there. Independent review is also outstanding.
- This is evidence for one part of the `identity` gate. The gate stays false.

## Reproduce

Python 3 with Capstone 5, rustc 1.95.0 and cached dependencies.

```sh
p=research/work-items/RE-010-node115-dispatch-unwind
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest tests.test_action_dispatch_unwind_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The tests flip each recorded CIE, CFI and table byte and require a failure every time.
[offline.log](offline.log) has the output. The captured node was not executed.

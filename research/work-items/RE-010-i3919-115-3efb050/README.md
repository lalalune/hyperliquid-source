# RE-010 #3919 — stack order in the Exchange JSON reader

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component exchange. Base `3a2ab957b183a2955a8848616ff36a956d078d9c`.
Independent MIT static experiment, plain storage only. No gate or registry change.

## Reproduce

From the repository root with Python 3.12.14, Capstone 5.0.7 and installed
rustup 1.95.0 toolchain with x86_64-unknown-linux-gnu standard library.
Test host macOS arm64, rustc 59807616e, LLVM 22.1.2. No Cargo, linking,
node or probe execution. The only build outputs are temporary objects.

```sh
p=research/work-items/RE-010-i3919-115-3efb050
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -IB "$p/replay.py" | diff -u "$p/offline.log" -
```

## Evidence

The [owner packet](../RE-001-i11362-w01-exchange-json-map-owner/) identifies
the caller at 0x40908e0 and field table. Replay checks the PC-relative FDE
at file offset 0x1271c44 and decodes all 15,374 instructions in ELF VA
[0x3efb050,0x3f0dfaf), file offset 0x3efa050. See offline.log for the
body hash, selected bytes, both complete Rust probe bodies and controls.

* The prologue leaves RSP 16-byte aligned under SysV. The load at 0x3f0bf32
  binds RBX to the memcpy import at 0x64df508. At 0x3f0c179 the copy is
  RSP+0x940 to output+0x1108 for 3,000 bytes. At 0x3f0c502 it is
  RSP+0x14f8 to output+0 for 4,328 bytes. The former comes from RSP+0x4f70
  at 0x3f0ae51, opposite the hyper_evm missing-field diagnostic.
* A distinct use of both ranges follows call 0x408c260 at 0x3efd527.
  Two words are held in R13/R12. Seven 16-byte lanes move from RSP+0x1508
  via RAX to RSP+0x940 before the optional call to 0x3f38930. The two
  words go to RSP+0x7b0 and the lanes go to RSP+0x7c0. The second sequence
  recurs at 0x3f0d2df. The check of +0x7b0 at 0x3f03258 leads to the
  staking literal. This supports a 128-byte field placement. No internal
  field types, helper semantics or unwind edge are assumed.

## Ordering constraint and inference

The [prior harness](../RE-010-node115-exchange-map-readers/README.md#limits)
reports 2,296 different bytes in its four-unit json exchange others wb build.
Its failed object is absent from that packet. This replay independently
predicts that count from the target without modifying any node bytes.

Hold the neighboring qword ending at +0x938 and vector starting at +0x25e0
fixed. Assume contiguous live storage for each copy, disjoint ranges and
8-byte granularity. All 21 direct movaps references in the interval belong
to the smaller range and require 16-byte alignment. Simply reversing at
+0x940 gives +0x1a28 and violates every one. Exhaustive placement gives
only two possibilities under these assumptions.

| Range | Observed | Reversed | Direct disp32 sites | Predicted changed bytes |
|---|---|---|---:|---:|
| 3000 | 0x940 | 0x1a20 | 470 | 940 |
| 4328 | 0x14f8 | 0x938 | 678 | 1356 |

Thus the eight bytes of slack move from the front to the end. Every
displacement changes in two bytes. Counts are static operands, including
LEAs. The prior 685 compiler uses of the large slot exceed the 678 emitted
references by seven. A causal link to the seven lanes is unproven.

## Rust comparison and limits

tail.rs tests whether the compiler can defer reading 112 bytes across a
callback. Shared input emits zero vector moves before and 14 after, failing
both phases. Exclusive input emits 14 before and 14 after. All 28 match the
target in order, opcode, direction, XMM register, width and relative lane
offset. The second 14 also match the repeated sequence. Comparison maps
RAX to RSI before and RBX after in the exclusive probe, and subtracts
0x940 from target RSP displacements. Only movaps/movups are compared.
A changed displacement in the compiled probe fails the same comparison.

This models storage lifetime only. The callback is a compiler experiment.
The target passes a different address to its intervening call. No raw
function equality, source mutability, full CFG, helper, relocation, vtable,
data or ELF closure is claimed. The full harness was not rebuilt. Next
compare its pre-frame allocation uses and final offsets to the predicted
0x938/0x1a20 pair and trace the seven excess uses before changing field types.

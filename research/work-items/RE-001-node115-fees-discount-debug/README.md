# RE-001 #3913 — Which field uses Discount::fmt?

Static fees evidence for Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `83d33282b0a6f1b550eb921ddd9a229e45bc0878`.
[Wave 1](../RE-001-node115-first-party-debug-wave1-census/main.rs)
models the seventh field as Opaque8C and Discount as a u64 tuple.
The caller connects that field to Discount and provides an independent
prediction for the formatter used inside the tuple.

## Evidence

All addresses are ELF VAs. File offsets subtract 0x1000 for .text and
0x2000 for .data.rel.ro. The .rodata and .rela.dyn offsets equal their VAs.
[Offline output](offline.log) includes the caller slices and decoded
R_X86_64_RELATIVE addends. FDE ranges constrain the scans.

* In ValidateCrossSupportAddArgs at 0x36ccc20..0x36cce6e, RAX loads
  the struct pointer from [RDI]. R9 takes base+0x30 and goes to rsp+0x78.
  The adjacent slot receives 0x646a1e0. The call at 0x36ccdd2 passes this
  pair by address in RCX alongside the 18 bytes of max_stake_discount.
  The table has null drop, size 8, alignment 8 and method at +24 resolving
  to 0x3713980..0x3713aa5.
* R11 takes base+0x40. Its spill at rsp+0x10 is itself addressed by the
  pair at rsp+0x98 for referrer_keep (call 0x36cce0a). Its method through
  0x6468e00 is 0x46dc810. Thus the two pairs differ by a reference layer.
* The Rust probe exposes Debug for &f64 through a trait object. Clearing
  only its three PC32 and three PLT32 operands at decimal offsets
  25,37,51,89,107,123 gives two matching 127-byte FDEs. Both dereference
  the input, load a double, clear the sign bit and compare against 1e16
  and 1e-4. Both resolve the same three tail destinations. The sibling
  field predicts the local copy for both tuple paths, corroborated by the
  Float caller at 0x44db400. Duration at 0x2772a90 uses the other copy.
  This supports f64 Debug semantics for the payload. Transparent wrappers
  and the original field declarations remain unresolved.

## Placement and limits

The two peers agree on four punctuation addresses and the pretty-print
adapter table. Their instruction layouts account for one extra pointer load
and the name length. Only one of 30 Discount substrings is followed by zero,
a pool-layout heuristic independent of the measured LEA. Rust strings
themselves require no terminator.

The replay encodes eight signed PC-relative operands in Wave 1 windows.json
row 294 from these predictions before comparing to the target. The archived
body improves from 263/293 to 293/293 bytes without masks and reverses to
its original hash. All eight shifted destinations, 29 alternate names, the
other helper pair and an opcode flip fail. This is a reference-placement
experiment. The archived u64 helper binding would be semantically wrong.
The fresh f64 derive inlines formatting and measures **573 versus 293**
bytes in both builds. No source identity, additional coverage, dependency
implementation, ownership or gate change is claimed. Next isolate the
inlining decision while retaining the f64 binding and verify the downstream
formatter and indirect writer calls.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, Python 3.12.3
and GNU objdump 2.42. Only the probe is compiled, no binaries are run.
Temporary builds stay under work/. Compiler flags are in replay.py.

```sh
make fde-index
p=research/work-items/RE-001-node115-fees-discount-debug
python3 "$p/replay.py" >work/discount-normal.log
python3 -O "$p/replay.py" >work/discount-opt.log
cmp "$p/offline.log" work/discount-normal.log
cmp "$p/offline.log" work/discount-opt.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

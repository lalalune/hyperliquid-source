# RE-005 #3907 · Batch encoder at 0x5823210

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Worker resolve-serialization-5823210. Packet only. Static offline evidence.

## Registration candidate

Submit **0x5823210..0x582347d** for serialization review. Its 621 bytes
match after ten four-byte ELF relocations. There are 34 raw differences
and 581 equal bytes outside fields. The two item bodies below establish the
bindings and must not be counted again as new coverage.

| Function VA | FDE | Bytes | Raw differences | Relocations | Equal after placement |
|---|---|---:|---:|---:|---:|
| 0x5823210 | 0x137ebc0 | 621 | 34 | 10 | 621 |
| 0x581dc30 | 0xf9bfac | 1824 | 120 | 41 | 1824 |
| 0x581d360 | 0xf9bf64 | 2244 | 92 | 31 | 2244 |

## Observations

The verifier uses the index as a locator and checks PC-relative FDE
starts, ranges and CIE backreferences against the ELF. Calls at 0x4e45f03
and 0x4e45fa5 in 0x4e45e70 pass the input and clear edx. The callee loads
the vector pointer and count at offsets 8 and 16. The calls at 0x58232a9
and 0x58233c9 have success tag 8, advance r14 and r13 by 376 respectively
and decrement byte counts in rbx and r15. The length helpers are also
called from four and three sites inside the respective item FDEs.
Those disjoint calls resolve the two prefix symbols before comparison of
the wrapper. Both item dispatch tables and all nine tags agree.

The 149 wrapper instructions include 17 direct branches. The LSDA matches
byte for byte. The two protected calls land at instruction indices 139
and 140. The wrapper FDE is 84 bytes on target and 88 in the object.
The extra four bytes are trailing DW_CFA_nop zeros. The range and CFI
program agree. CIE identity and link-dependent PC and LSDA pointer fields
are excluded from CFI equality. Both item FDEs have equal record lengths.

## Reconstruction and limits

The earlier RE-005-node115-whole-serialization-proof recorded 629 bytes
and a 168-byte frame with an opaque item. Here a separately callable
two-pass encoder is inlined into the batch entry. Keeping its address
visible preserves the argument boundary. At LLVM inline threshold 500
the entry remained a jump. At 1000 with two CGUs the compiler reuses
stack slots and emits the target 136-byte frame. Taking the slice before
the prefix write preserves both loads. The same Body9 implementation
specializes for counting and writing. Inlining HashNum resolved a final
six-byte load-order difference in the counting body. These are sufficient
build choices. Original source names and compiler flags remain inferred.

The wrapper's undefined Body9 relocation symbols resolve exactly to the
other CGU's two definitions. The replay uses S+A-P at compiler relocations
only, with PC32 (2), PLT32 (4) and GOTPCREL (9, slot VA). The log contains
unplaced compiler hex, hashes, exact symbols, offsets, addends, bindings
and table records. Target FDEs, tables, constants, GOT and PLT supply
placement evidence. No independently linked address layout is claimed.
The two overflow locations reference the same target write.rs line 78,
column 9. Compiler panic location contents are outside the comparison.

This harness adapts MIT project sources from
RE-005-i3929-serialization-encode-to-vec-and-u8x20/bincode_fork.rs,
RE-005-node115-serialization-forward-frame-encoders/harness
(body9_size.rs and lib_size.rs/lib_vec.rs), and the prior whole-serialization
packet (build, lockfile, wrapper and static checks). Variant 6 models a
72-byte signature, a 56-byte tail and a trailing 20-byte field. The writer
calls the tail helper while the counter inlines its fields. Type meanings
and opaque nested helpers remain provisional. Prefix bodies in this build
are 149 vs 180 and 644 vs 640 bytes. Helper internals, panic data, full
dependency closure and whole-node equivalence remain open. No gate change.

## Evidence

Change types: non-ui

Test results: Linux AMD64, rustc 1.95.0, offline locked jemallocator,
Capstone 5.0.7 and pyelftools 0.32. Initial make doctor and make verify
passed at 9bb25687dd3dbc774a2d3ac010f348e82793d54c. Two independent
object builds on eaaf1086bdb50388144b27258334bf68aa187587 produced
identical logs. The submitted commit identifies the tested packet.
Run from repo root with the authenticated ELF, FDE index and cached crates.

```sh
p=research/work-items/RE-005-node115-resolve-serialization-5823210-proof
bash "$p/rebuild.sh" > work/resolve-5823210.log
cmp "$p/offline.log" work/resolve-5823210.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: The same target now has a complete 621-byte placed
comparison with both item calls bound across CGUs. Seven post-digest
single-bit mutations must fail, covering both item calls, stride, stack
allocation, both tables and a disjoint caller.

Runtime logs: [offline.log](offline.log) records the static replay.
No captured program was executed. Full integration testing is separate.

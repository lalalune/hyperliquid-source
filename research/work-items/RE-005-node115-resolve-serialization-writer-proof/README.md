# RE-005 #3907 · #115 nine-way item writer

Registration candidate for serialization, Linux x86-64 node #115
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One existing Rust body at [0x581d360, 0x581dc24), 2,244 bytes.
This upgrades the placement evidence for the same window in
RE-005-node115-whole-serialization-proof. Count it once.

## Evidence

Change types: non-ui

Test results: Base affe9dfab1deb8d3313c8b40e9cd434c47d757b7 on Boat Linux AMD64.
Run from the repository root with the pinned compiler and local artifact.

```sh
p=research/work-items/RE-005-node115-resolve-serialization-writer-proof
make doctor
make verify
bash "$p/build.sh" >work/writer115.replay
diff -u "$p/offline.log" work/writer115.replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: The earlier replay supplied a VA per symbol. Here the
resolver receives a digest-checked image with the writer zeroed before ELF
parsing. It prints the predicted hash before reopening the body. The known
assignment and prior results were available to the author. Blindness applies
to the computation. No placement uses the prior verifier or its output.

Runtime logs: [offline.log](offline.log) records the build and static comparison,
including raw and predicted hashes. No node execution. [writer.hex](writer.hex)
is the unplaced compiler section. [relocs.tsv](relocs.tsv) records section,
hex offset, ELF type number, signed decimal addend and exact symbol or section
name. Replay checks both files against fresh ThinLTO output. The build reuses
the project's MIT derive.py and forward-frame harness through that script,
compiling only the model library and Body9 driver. No wrapper build is needed.

## Observations

* The call at 0x58233c9 in the 0x178-stride loop selects the writer. The
  .eh_frame_hdr binary search gives FDE 0xf9bf64. Its backreference resolves
  to the same 24-byte zR CIE as the compiler emits at object offset zero.
  The target CIE is at 0xca6ed8. Rebase the CIE distance and apply the one
  PC32 initial location relocation to match all 72 FDE bytes. No L encoding,
  zero FDE augmentation length and no LSDA. The index row agrees.
* Direct calls in 0x581f160 give eleven distinct helper addresses.
  The 16-byte element loop at 0x5aaa9d9 supplies the twelfth. All twelve
  resolve uniquely by role within these callees using registered #115
  catalogue labels, full helper hashes and independently read FDE extents.
  Repeated references reuse one binding. The unique memcpy GLOB_DAT supplies
  the GOT slot.
* Nine compiler PC32 addends determine arm PCs. Exactly one aligned .rodata
  location satisfies all nine signed differences, 0x935adc. Flipping bit
  zero of entry eight leaves zero matches. The predicted CFG has aligned
  branch targets and nine fallthrough stores of tags 0 through 8.
* Applying S+A-P to 29 PLT32 calls, one GOTPCREL and one PC32 yields
  2,244/2,244 equal bytes with no masks. The unplaced object differs at
  92 bytes. Capstone recovers precisely the 31 field locations and values.
  Single-bit changes to each field and a non-field byte fail equality.

## Inferences and limits

Role names are model-to-catalogue hypotheses. In particular PairMainSecond
is associated with the two-Arc record by the 16-byte loop and PairTail
with write_peer. The reserve symbol hash differs from the catalogue name.
The independent calls establish the target addresses, and the withheld
comparison tests the assignments. Helper stubs do not reconstruct callees.
This uses the existing linked image's external references and unwind
directory. It does not reproduce global linker ordering, establish transitive
identity, add wrapper coverage or change a gate. Full suite and integration
remain with the reviewer.

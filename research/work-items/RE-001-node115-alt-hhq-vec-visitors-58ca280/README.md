# RE-001 node 115 · VecVisitor<(u64, HashHardQuorum<H>)> over rmp SeqAccess, 0x58ca280 and 0x58cd140 (partial)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Dependency `vendored-crates`
(serde_core 1.0.229 `VecVisitor::visit_seq` over `&mut rmp_serde::decode::SeqAccess<ReadRefReader<[u8]>>`),
allocation `foundation`. Result: **partial**. Both windows have the full FDE extent (826 bytes) and differ from
node #115 in 9 bytes outside relocation fields. They are not byte-identical.

## Observations

* 0x58ca280 and 0x58cd140 are two 826-byte FDEs with the same code apart from call displacements. Each reserves
  `min(len, 0x2762)` elements of 0x68 bytes (`imul r15, rbx, 0x68`), reads elements through the tuple decoder
  0x4c00430 / 0x4bec580 (RE-008-alt-vote-trackers: `any_inner::<TupleVisitor<u64, HashHardQuorum<H>>>`), and on
  error drops the elements already decoded.
* The element drop loop calls 0x5b0d830 at element + 8 (`add rdi, 8` at 0x58ca4e4) in both FDEs. 0x5b0d830 (362
  bytes) is the drop of two L1Maps of 96-byte rows. Direct callers: 38 FDEs. So the drop glue of the tuple
  `(u64, HashHardQuorum<H>)` is inlined there and the glue of `HashHardQuorum<H>` is not.
* Built from the RE-008 vote-tracker type model (unmodified copy in [harness](harness)), the two instances
  (`H = L1Hash` and `H = AbciDigest`, both stand-ins) compile to the same 826 bytes. The only non-relocation
  difference is at offsets 612..621: the built loop calls the tuple glue at element + 0 (no `add rdi, 8`; one
  shorter alignment nop). Everything else, including the frame, block order and the other relocation fields,
  is the same.

## Comparison

| Target | Bytes | Raw-equal | Non-relocation bytes | Equal non-relocation | Relocation-qualified |
|---|---:|---:|---:|---:|---|
| 0x58ca280 | 826 | 771 | 766 | 757 | no |
| 0x58cd140 | 826 | 771 | 766 | 757 | no |

The numbers are in [compiled.json](compiled.json) and [offline.log](offline.log).

## Inferences and unknowns

* Which of the two node instances holds which hash type is not established. The records pair them by address
  order (L1Hash stand-in with 0x58ca280). The bodies are identical, so the comparison does not depend on it.
* Inference about the remaining gap: in the built crate the `HashHardQuorum<H>` drop glue is a local copy in the
  `serde_core::de::impls` unit with one caller (the tuple glue), so LLVM inlines it into the tuple glue, and the
  tuple glue then stays a call. In node #115 the `HashHardQuorum<H>` glue was not inlinable there.
* Tried in scratch builds (not committed, so not evidence here): crate codegen units 1 to 32; by-value
  iteration users of `BTreeMap<Address|CValidator, Signature>`, which make `dying_next` out of line and the
  `HashHardQuorum` glue 362 bytes like 0x5b0d830 but leave the visitor unchanged; extra `HashHardQuorum<H>` and
  `Option<HashHardQuorum<H>>` users; `-Zshare-generics=yes` (876 and 902 bytes). None closes the gap.

## Replay

On Linux x86-64 with rustc 1.95.0 and the crates of [harness/Cargo.lock](harness/Cargo.lock) in the cargo cache:

```sh
python3 research/work-items/RE-001-node115-alt-hhq-vec-visitors-58ca280/record.py --out <scratch dir>
```

Add `--write` to rewrite bodies.bin and compiled.json. Keep `--out` outside the repository.

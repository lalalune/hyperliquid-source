# RE-002: the 10-byte median3_rec 0x43584d0 of the (NoVoter, Time) sort

- Component: `foundation`, dependency `rust-core` (issue 11390)
- Target: Linux x86-64 node 115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: partial. 1 complete function (10 bytes) is equal outside its one relocation field, and that field (a
  call to itself) resolves equal; not linked.
- Addresses are ELF VAs. Nothing captured or built is executed.

## Answer

0x43584d0 (`push rax; shr rcx, 3; call 0x43584d0`) is rustc 1.95.0 `core::slice::sort::shared::pivot::median3_rec`
for elements `(NoVoter, Time)`. `NoVoter` has no variants in the RE-008-alt-vote-trackers harness, so the element type is
uninhabited, the comparison is unreachable and LLVM keeps only the first recursive call. The body is compiled from that
harness unchanged (build.sh). Its only other reference is the call from the registered quicksort of the same sort,
0x42d0f20 (tools/refs.py, offline.log).

## Observations and limits

- `packet.py --check` (offline.log): the 6 bytes outside the relocation field are equal; the field resolves equal;
  a one-bit change and a one-byte shift are rejected. No field was filled from the target.
- The body follows from any uninhabited element type with this size; the harness type only fixes that.
- Upstream `core` code, tagged `rust-core`. No gate changes.

## Reproduce

```sh
P=research/work-items/RE-002-node115-rust-core-novoter-median3
$P/build.sh OUT && python3 -B $P/tools/packet.py $P --rebuild --objects OUT/objects
python3 -B $P/tools/packet.py $P --check
```

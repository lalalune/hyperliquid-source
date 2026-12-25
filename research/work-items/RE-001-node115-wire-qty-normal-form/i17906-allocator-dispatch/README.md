# RE-001 #17906 · Which allocator build fits the WireQty growth calls?

Assets / foundation, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f45fa5396965b149eacf19969badfbbcdc6af7ae. Static reads only.

## Reproduce

From the repository root use the default build a in ../i17906-unwind-routing/README.md
and two fresh output directories sp1 and sp2 under work/i17906. The same locked
RE-004 harness and vendor tree build with stats and profiling enabled on
tikv-jemallocator. Rust 1.95.0 (59807616e), Ubuntu GCC 13.3.0, Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.33. No ELF execution or dependency edits.

```bash
p=research/work-items/RE-001-node115-wire-qty-normal-form/i17906-allocator-dispatch
bash "$p/build.sh"
python3 -B "$p/dispatch.py" >work/i17906/dispatch && diff -u "$p/raw.txt" work/i17906/dispatch
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -m unittest discover -s tests -p 'test_wire_qty*.py' -v
```

## Evidence

The historical shift failure did not reproduce (23 tests passed). The earlier
writer-growth comparison ended at four distinct slots. Following the writer
vtable through reserve to finish_grow gives these calls in instruction order.
ELF virtual addresses, complete FDE lengths, no alignment gaps.

| Call | Target | Source symbol | Default length | Both feature builds raw / size | Fields |
|---|---|---|---:|---:|---:|
| 0x43bd5bd | 0x635a790 | _rjem_rallocx | 11 | 11/11 | 1 |
| 0x43bd5cb | 0x635a7a0 | _rjem_realloc | 3868 | 7792/7975 | 158 |
| 0x43bd5f6 | 0x63577f0 | _rjem_mallocx | 4847 | 11851/12182 | 230 |
| 0x43bd601 | 0x6355830 | _rjem_malloc | 178 | 186/194 | 4 |

For positive byte growth with alignment one the comparisons at 0x43bd59c
and 0x43bd5d8 take the ordinary realloc and malloc paths respectively.
RSI at 0x43bd597 selects whether an old allocation exists. The two x
variants belong to the generic helper. No dynamic invocation is claimed.

## Implementation and comparison

raw.txt retains call bytes, full FDE hashes, differing byte indices and
resolved edges. The pinned RE-002-node115-jemalloc-source-link report supplies
target symbol hypotheses and exact field lists by VA. Each fresh jemalloc.pic.o
section matches its unlinked digest and all relocation offsets, types, names
and addends after sorting by offset. Each target digest and encoded relocation
value agrees. Only the four bytes at each of 393 fields (ELF types 2, 4, 22,
42) are excluded for linked comparison. Both runs give 19840/20362 raw,
18790/18790 outside those fields. Repeated caller comparisons are context.

The 235 PLT32 and local .text transfers per image resolve by E8/E9 operands.
Check candidate symbols and target records, dropping .text. and the target
unlikely. section prefix. External stubs use FF25 and JUMP_SLOT names.
The prior raw window at 0x6349510 is outside the supplement, so compare
its 66 bytes and both FDEs separately against sz_size2index_compute.part.0.
Redirecting the wrapper tail to malloc survives masking but fails symbol
resolution. Flipping byte four of each destination fails text comparison.

## Limits

This is a sufficient feature configuration for these four extents. Other
feature combinations, data initialization, transitive callees, runtime,
whole-ELF identity and hosted success are unresolved. Existing native
windows overlap all four. No registration or gate requested. Next check
whether unwind deallocation uses the same size tables and TLS as malloc.

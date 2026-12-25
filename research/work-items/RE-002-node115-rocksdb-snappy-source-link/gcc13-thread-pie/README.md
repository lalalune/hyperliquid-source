# RE-002 #11391 · Thread dispatch in PIE links with dynamic C++ imports

Foundation, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at base 71717f3a9020e33f47391ab8d7b5b35735f84fa8.

## Reproduce

From the root with the node FDE index and Python 3.12 run

    e=research/work-items/RE-002-node115-rocksdb-snappy-source-link/gcc13-thread-pie
    python3 "$e/replay.py" > work/thread-pie.log
    cmp work/thread-pie.log "$e/results.txt"
    (cd "$e" && sha256sum -c MANIFEST.sha256)

Static link experiments only. No output executed. The background function
provides a link entry without CRT or a main routine. The log identifies GCC,
binutils, Rust LLD, the sibling dispatch MIT probe, object and actual DSO
inputs. The first source digest is inherited from options-cleanup. Preliminary
links without libc failed on __stack_chk_fail. All measured links include it.

## Observations

The previous shared-object experiment left imports unresolved. Here both
providers link the same PIC object as NOW PIE against libstdc++, libgcc_s
and libc. Only --icf changes within a provider.

Each slot row gives target and linked slot VAs, target and linked entry
VAs and complete raw bodies in that order. Lengths agree with target FDE
ends and linked symbol sizes. Target text and PLT offsets subtract 4096.
Each pair of edge rows follows the actual linked and target rel32 branches
through RIP-relative jumps to versioned JUMP_SLOTs. All 12 base destructor
edges reach GLIBCXX_3.4.22 (target 0x63f12a0) and six sized deletes reach
CXXABI_1.3.9 (0x63f0d80) per build.

All six invokers match 191 raw bytes. All twelve destructors differ raw.
After verifying the vtable or versioned import endpoint, replay re-encodes
only the displacement at offsets 7 and 19 for D1 and 7, 23 and 37 for D0.
All 384 destructor bytes then match. Each of 30 single-bit displacement
changes per build breaks the corresponding endpoint. No other masks.

| Distinct methods | Distinct bytes | Recipes |
|---:|---:|---|
| 18 | 575 | gold none, LLD none, LLD safe |
| 15 | 473 | gold safe, gold all, LLD all |

## Limits

The DSO folding result survives PIE linkage for this input. Both providers
emit IBT landing pads before the two imported jumps, absent in #115.
Thus no tested link matches both body identity relationships and stub form.
No claim about actual provider, startup, integrated flags, runtime symbol
providers or whole ELF. No new registration or gate. Next isolate GNU
property merging while holding the thread object fixed.

# RE-002 #11391 · Rust and GCC array order and LLD addend storage

Foundation, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 608e8c6a5294cbd055a9524a2ebc4cc541826f79. Static comparison only.

## Reproduce

From root with the node FDE index and Ubuntu tool versions in results.txt

    d=research/work-items/RE-002-node115-rocksdb-snappy-source-link/gcc13-thread-arrays
    python3 -B "$d/replay.py" > work/arrays91
    cmp work/arrays91 "$d/results.txt"
    (cd "$d" && sha256sum -c MANIFEST.sha256)

The replay builds an empty Rust main with installed Rust 1.95 std,
the sibling MIT thread-dispatch probe at GCC -std=c++17 -O3 -fPIC
-ffunction-sections and the driver's Linux CRT objects. It roots the
background function via -u, links libstdc++ and records the map inputs,
object and executable hashes. No generated or captured program runs.

## Evidence

The previous PLT links used a C++ entry without the normal start files.
Both rustc -O links here keep IBT/SHSTK on the five CRT inputs and
states.o and emit seven plain imports. All seven versioned names occur
among the target's 278 plain stubs. Each ff25 resolves to its JUMP_SLOT.
The map orders GCC fini, std priority 00099, GCC frame_dummy. Starting
at ELF VA 0x63f36c0 these correspond to the target RELATIVE addends
0x14193a0, 0x5ca55c0 and 0x14193e0. Only this array prefix is compared
by function. The file offset is VA minus 8192 here and minus 4096 in text.

Both links reproduce all nine frame_dummy bytes including the jump to
register_tm_clones. The argv FDE matches 12/18 raw and 18/18 after
replacing only the two disp32 fields at +6 and +13. The replay checks
the two candidate BSS symbols and the target cells at 0x6500000 and
0x6500008 before placement. See RE-002-node115-std-argv-init-source
and RE-002-node115-gcc-crtstuff-provenance for prior source attribution.

## Controlled result and limits

Changing only --apply-dynamic-relocs preserves the full candidate text
and all 579 relative destinations and addends. Default LLD 22.1.2 leaves
all 579 file words zero. The option fills all 579 with nonzero addends.
All 59,534 target RELATIVE words are zero with nonzero addends, including
all 169 constructor/finalizer slots. The log groups them by section and
records a rejected bit flip in each of the five sections. This excludes
the enabled setting in this matrix assuming no post-link rewriting.
Explicit disable and default remain indistinguishable.

No full ELF, historical command, runtime, new registry credit or gate
claim. Next isolate GOT relaxation on the linked entry and main path.

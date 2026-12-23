# RE-002 #11391 · Why can ENDBR64 thread methods use a plain PLT?

Foundation, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 70cae1978709f65533a4e13b62087497218e58e3.

## Reproduce

From root with Python 3.12 and the node FDE index run

    e=research/work-items/RE-002-node115-rocksdb-snappy-source-link/gcc13-thread-plt
    python3 "$e/replay.py" > work/thread-plt.log
    cmp work/thread-plt.log "$e/results.txt"
    (cd "$e" && sha256sum -c MANIFEST.sha256)

Static only. Reuse thread-pie compiler, sibling MIT dispatch input, three
DSOs, entry and NOW PIE flags. Object and ELF hashes, tool versions and
GNU notes are in the output. The first source digest is inherited from
options-cleanup. Gold and Rust LLD use --icf=none. GNU BFD uses defaults.
Within each provider change only -fcf-protection on an empty C++ translation
unit from /dev/null. No thread code changes. No executable loaded.

## Target observations

The prior PIE probe failed both destructor stub comparisons. Here the
target census checks every JUMP_SLOT in relocation order. The 278 stubs
after PLT0 at 0x63f0a30 occupy 4448 bytes. All start with ff25, push
their own index and branch to PLT0. All file-image pointers at
0x64ee158 + 24 + 8*i equal stub VA + 6 despite NOW. The header holds
.dynamic and two zero words. Section headers supply file offsets
(PLT subtract 4096, GOT.PLT subtract 8192). Rows give versioned import,
stub VA, cell VA, index, resolver stub, indirect branch block and initial
cell value. The two blocks coincide for plain entries. These linker
stubs are bounded by section stride and relocation count, without FDE
claims. The sibling PIE packet gives actual destructor branch sites.

## Controlled comparisons

All twelve links retain six target versioned imports including thread
start, base destruction, new, sized delete, stack check and unwind resume.
Full and branch each produce split IBT stubs on all three providers.
Return and none each produce plain stubs. Hence removing IBT from just
the additional input suffices in these links even with unchanged GCC
thread landing pads. Removing only SHSTK does not.

For each plain link all six raw stubs differ. After validating both
sides independently, re-encode disp32 at +2, relocation index at +7
and disp32 at +12 using target coordinates. All 96 bytes then agree.
Flipping a bit in each of stub VA, cell VA, index and resolver VA breaks
equality. PLT0 uses only two disp32 fields at +2 and +8. No padding masked.

| Provider | Plain builds | PLT0 after placement | Slot section |
|---|---:|---|---|
| GNU gold 1.16 | 2 | 12/16, four 90 bytes | .got.plt |
| GNU BFD 2.42 | 2 | 16/16 | .got |
| LLD 22.1.2 | 2 | 16/16 | .got.plt |

Only the two plain LLD cases reproduce all three properties together.
The target resolver ends in 0f1f4000. BFD's merged GOT explains why
matching resolver bytes alone leaves ambiguity.

## Limits

This distinguishes recipes in this matrix. It cannot identify the
historical linker, which input affected property merging, custom scripts,
runtime resolution or full link layout. No new raw byte registration,
Rust implementation or gate. Next compare the same mixed inputs with
the actual Linux CRT objects and check their init array relationships.

# RE-010 #3919 recursive sort of borrowed funding keys

Exchange, Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Base 3cc1945863bfbd7f93ea888cbe09ead2d0654dec. Same locked
rsc5_nearfix_rv2 harness and inputs as long-key-sort. Static only.

## Reproduce

From root with locked package cache and two fresh build directories

    p=research/work-items/RE-010-node115-exchange-funding/key-quicksort
    for build in build rebuild; do
        bash "$p/../long-key-sort/build.sh" "work/i3919-sort/$build"
        bash "$p/run.sh" "work/i3919-sort/$build" >work/quick-result
        cmp "$p/offline.log" work/quick-result
    done
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: long-key-sort linked the funding collectors through
drift sort to slot 0x64eb9b8. Its callee [0x4ec44f0,0x4ec4a5f)
had seven open relocations. At linked ELF VAs the recursive call uses
that same slot, the fallback calls 0x4f619f0, the pivot compares raw
at 0x4e66b80 (176 bytes) and small sort at 0x541a7a0 matches the
existing census input and registered target hashes. Prior memcpy and
panic bindings retained under the previous placed-body digest.

Multiple identical location pairs exist. Use the independent sibling
FDE at 0x4e7c400 to predict all three PC32 destinations from its LEAs.
Require the compiler message, both 24-byte Location sections and both
RELATIVE path references to match, including the 95-byte compiler path,
line and column. The choice of shared placement is a tested inference.
All eleven fields use destination minus four minus field VA. No masks.

Runtime logs: offline.log includes tools, prior replay hashes, actual
compiler symbols, control flow, location bytes, original and linked
Rust sections and target bytes. Both builds replay the first packet.

Test results: two identical logs. One full quicksort FDE improves from
1349/1391 compiler bytes and 1365/1391 prior to 1391/1391 placed.
Seven shifted bindings and two boundary corruptions rejected.
make verify passed during this assignment. On this base the unchanged
registry failed make catalogue-check at tools/byte_progress.py:390
with Comparison evidence must be hash-pinned.

## Results and limitations

Controller candidate replaces node115-rsc-4ec44f0 as rust-core with
linked hex and zero residual fields. No additional window or gate.
Representative types only. Helper internals, dynamic calls, unwinding
and complete exchange identity remain outside this comparison. Next
trace the funding tree with 21 retained keys through the actual sort
scratch allocation and builder handoff.

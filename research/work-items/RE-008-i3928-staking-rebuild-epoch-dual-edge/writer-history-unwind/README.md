# RE-008 #3928 Epoch writer and history cleanup landing pads

Staking on Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ab5ab1cd752a69267468105365b65860bedcd530. MIT static replay.

## Evidence

Change types: non-ui

Proof of change: history-ownership and delegation-snapshot checked code.
Here the paired writer's own .eh_frame relocations select its exception
tables. The writer calls insert at +641. The Rust insert's +269 and +351
fields select tree and slice. The latter's +285 selects the pair. Insert
still differs, so the mapping across it is inferred from the sibling
target xrefs. No claim that insert has matching unwind behavior.

Test results from offline.log, complete functions at ELF VAs:

| role | start | code after placement | raw LSDA VA and equal bytes | FDE object / target |
|---|---|---:|---|---|
| writer | 0x36cab90 | 1564 | 0x2bb140 72/72 | 88/84 mismatch |
| history tree | 0x3932f00 | 205 | 0x2d51e0 40/40 | 52/52 equal |
| history slice | 0x4536920 | 308 | 0x33f674 52/52 | 80/80 equal |
| history pair | 0x4536170 | 225 | 0x33f5e8 36/36 | 100/100 equal |

All 27 call-site ranges decode on instruction boundaries. Sixteen have
landing pads. The writer protects six calls to validator slice 0x452bde0.
The final two use action 1, landing directly on indirect calls through
0x64df4c0. All six action-1 entries across these functions select that
same panic slot. The tree's call to snapshot at 0x3932f90 lands on
0x3932fb2, where the cleanup path calls the guard at 0x3932fba.

## Reproduce

From repository root, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7,
GNU ar, rustc 1.95.0, offline dependencies as in delegation-snapshot:

~~~bash
p=research/work-items/RE-008-i3928-staking-rebuild-epoch-dual-edge
bash "$p/signer-error-dispatch/prepare.sh"
python3 -B "$p/epoch-cleanup-placement/check.py" >work/i3928/ep3928
cmp "$p/epoch-cleanup-placement/offline.log" work/i3928/ep3928
d=$p/writer-history-unwind
python3 -B "$d/check.py" >work/i3928/uw3928
cmp "$d/offline.log" work/i3928/uw3928
sha256sum -c "$d/MANIFEST.sha256"
~~~

Runtime logs: offline.log records source hashes, compiler flags, bytes
and edges. Two builds produced identical logs. Only independent synthetic
tests execute during preparation. No captured execution.

## Implementation and limits

Reuse the paired Rust and signer-unwind comparison method. Code plans
give effective destinations including symbol offsets. Encode dest-P-4.
FDEs use the backward CIE distance and PC-relative function and LSDA
addresses. The shared 32-byte CIE matches after personality placement.
No masks. Truncation and single bit flips at each byte fail for all
claimed unwind matches. The writer differs in its length word and four
extra trailing zero bytes. Keep both lengths and exclude it from equality.
No new window, registration or gate. Personality implementation, inserted
map code and whole ELF remain open. Next compare unwind records across
the three nested consuming iterators.

# RE-001 #3929 · Does the final packet release own a joined result?

Foundation / node-runtime, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3625d893bb85081ffb771197eaf0ebedee535765.

## Reproduce at repository root

```sh
p=research/work-items/RE-001-node115-entry-start/thread-result-5ce8390
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/replay.py" >work/result.log && cmp work/result.log "$p/offline.txt"
```

Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, GNU readelf 2.42.
Two rustc 1.95.0 --edition=2021 --crate-type=cdylib -O
-Cllvm-args=-inline-cold-callsite-threshold=90 --emit=obj result.rs
builds plus rustc --edition=2021 --test result.rs. No Cargo dependencies.
Only synthetic tests execute. Base make verify passed. Base make
catalogue-check reported stale research/catalogue/components.json.

## Evidence

shutdown-detach-5cf3570 left the second reference opaque. Its replay
binds both shutdown join calls to ELF VA [0x5cf7550,0x5cf76ae).
After pthread_join succeeds and the weak and strong checks pass,
join saves packet+32 and +40, tests bit zero at +24 and clears the
entire tag before either reference is released. The saved pair returns
in RAX and RDX. Both join and detach resolve final packet ownership
through RELATIVE 0x64ecc48 to [0x5ce8390,0x5ce84c4).

There the first call passes packet+16 to 0x5cfc3e0. This helper
checks the tag and data, conditionally calls the table destructor
and clears the tag at 0x5cfc446 on the normal path. Thus a successful
join suppresses disposal of the transferred value here. The nullable
scope at +16 drops before the residual result. Its last reference
uses 0x64ecc50 to 0x5ce8660, which in turn can release the thread
via the same 0x64dfe58 as detach.

If the first call unwinds, 0x5ce8476 still handles the scope.
An exception in normal scope release lands at 0x5ce8471, skipping
that step. Both paths reach [0x5ce7d70,0x5ce7dff) with packet+24.
A throwing residual destructor still releases nonzero storage.
The outer weak count guards the 48-byte packet release.

## Comparison and limits

The first local scope guard produced an extra panic edge. Making
scope an owned field and allowing cold storage cleanup to inline
reproduced both complete functions in one object. The inline setting
is a build witness. No original compiler flag claim.
offline.txt records 277/308 raw packet bytes and 134/143 raw result
bytes. After 13 checked GOTPCREL and PLT32 placements all 451 match,
zero masks. Exception tables match 40/40 and 12/12. Flipping one
bit per byte breaks equality in all 503 controls.

The 210 cases combine five processor/failure modes, three scope states,
two weak counts and seven tag/data/table layouts. They check event
order, counts and allocation flags including zero size and alignment
above 16 or size. Mocks record releases without freeing memory.
Preservation of a live tag across the processor boundary is a synthetic
stress case. The probe forwards that call and excludes its body.
No double panic, actual pthread, allocator or node execution. Assume
exclusive final ownership, live indicated tables and valid alignment.

The registered w4-thinlto-rust-alloc and rsc windows already cover
both functions. No new registration or gate requested. Names are
inferred from catalogue labels and field use. Next compare the
scope finalizer at 0x5ce8660 and trace the last outstanding thread
notification in 0x5cfc3e0.

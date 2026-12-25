# RE-007 #3920 · HIP-3 update bindings from other functions

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [original Rust build](../RE-007-node115-i3920-step2-b/) at source base
`3cd8446c63d55ccd4a9908f5bf4388fc25984a79` provides the complete sections
and compiler relocations. MIT. All ranges use linked ELF virtual addresses
and exclusive ends.

Does the apply caller still match when its own instructions and those of
the ring filter are unavailable for placement? All **634 bytes** agree.
The ring's 15 fields remain conditional. The intermediate operations still
have different extents.

## Replay

Follow the source packet's offline commands to reproduce the compiler
outputs first. From the checkout root with Python 3.14 and Capstone 5.0.7
run

```sh
set -eu
p=research/work-items/RE-007-node115-i3920-step2-bindings
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
```

## Evidence

Change types — non-UI. [Offline results](validation.log) and
[references](records.json) cover static comparison only. No captured
executable ran. No shared source or gate change.

The verifier clears both candidate text ranges before choosing any address.
It separately substitutes 0xcc throughout them and checks that all computed
bindings and emitted bytes remain identical. It reads FDE ranges from the
frame records. The three messages in the authored change loop each occur
once in .rodata. Among decoded FDEs with direct RIP-relative MOVUPS loads
of the message starts, only 0x469e2e0 references all three. Apply's PLT32
relocation names that change-loop symbol.

Two calls inside the selected loop identify its cleanup callees. The
0x469eaa3 destination matches the complete Rust deque destructor outside
its own nine fields. The 0x469eadd destination matches the whole archived
[iterator destructor](../RE-002-node115-hashbrown-residual-folds-link/)
at offset 20,838. Each match is unique among direct calls there. The
corresponding two object symbols also occur in the Rust loop. This
distinguishes the roles while preserving the new iterator destructor's
19 fixed-byte differences. The [allocator excerpt](../RE-002-node115-jemalloc-source-link/)
at offset 84,307 selects a unique FDE and then its unique GOT slot by
RELATIVE addend. A JUMP_SLOT import identifies the resume stub.
Both prior excerpts are selected by digest. No live registry is needed.

The verifier computes each four-byte field as destination minus four
minus field VA and rejects eight shifted destinations. No bytes are
excluded in the [placed apply caller](placed.bin). The ring calls a
truncate cleanup that occurs at two compatible addresses. The external
deque destructor selects 0x4532fb0, whereas the compared ring selects
0x45312d0. This packet leaves that choice open.

| Entry | Allocation | Compiler bytes | Target bytes | Comparison |
|---|---|---:|---:|---|
| 0x448cad0 | dex-registry | 634 | 634 | 604 raw, 602/602 outside fields, 634 placed |
| 0x454e780 | foundation, rust-alloc | 1,292 | 1,292 | 1,232 raw, 1,232/1,232 outside fields |
| 0x469e2e0 | dex-registry | 2,241 | 2,196 | unequal extents |
| 0x3ce9710 | foundation | 1,076 | 1,381 | unequal extents |

The [unmatched excerpts](unmatched.bin) concatenate the first two complete
unmatched object sections in source packet order. They receive zero
aligned bytes. The change loop belongs to the update. L1Map retention
follows the existing foundation allocation of comparable specializations.
These allocations and the role assignments are inferences.

[Placed candidates](placed-candidates.json) retain the [unplaced
comparison](candidates.json) of apply under prior_candidate. Select only
one of the two lists. The ring row is identical. The two unequal rows stay only
in candidates.json: the [later rebuild](../RE-007-node115-dex-registry-sub-deployers-changed/)
matches both functions and registers them. There is no
claim of a new collector, transitive helper identity, original link layout,
runtime behavior or complete registry equivalence.

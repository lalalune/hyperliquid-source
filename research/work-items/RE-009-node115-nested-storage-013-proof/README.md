# RE-009 #3910 · Checkpoint cursor exits on #115

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Checkout and source base `eaaf1086bdb50388144b27258334bf68aa187587`.

Which RocksDB cursor results end the checkpoint rebuild and which skip one
row? [The child library](../../../src/node115-db/checkpoint-hash/lib.rs)
takes a generic iterator in rebuild_table. Its scan uses `item?`.
[The probe](../RE-009-node115-checkpoint-hash-batches/probe.rs) supplies
a forward DB iterator. The prior batch packet binds row decoding and folds.
The new check follows the native cursor underneath that interface, including
the split between missing key and missing value. The probe is offline test
code. The child manifest points to lib.rs and does not establish production
linkage.

## Observations

ELF virtual addresses, hexadecimal. Each constructor has a direct call to
its scan. These are the zero-result branches inside those scans.

| Table | Constructor call | Scan | Early validity or null key | Late validity or null value | Pending fold |
|---|---|---|---|---|---|
| Es | 3c282bf | 3d4a640 | 3d4aafa | 3d4a7b0 | 3d4c090 |
| Ea | 3c27fdf | 3d4acf0 | 3d4b21a | 3d4ae70 | 3d4be10 |
| Ec | 3c2859f | 3d4b410 | 3d4b8c2 | 3d4b590 | 3d4bb90 |

[Raw replay](offline.txt) gives the nine RELATIVE slots and targets,
virtual displacements in decimal, 17 call and branch encodings, and
per-scan references. Ea and Ec cache slot 64e20a8 in r14 after the first
test. Es calls through memory each time. The wrappers dispatch via +0x10
(test AL), +0x48 and +0x50 (test RAX). The latter two store RDX through
the caller's length pointer. For example Es 3d4a7fb jumps forward to the
pending count check, while 3d4a89a jumps back to pass r15 to 5d348e0
(virtual +0x38). The late AL test takes that same backward edge.

At each forward destination the count at rsp+0x20 controls a bypass.
Nonzero reaches the table fold and merge loop. Both paths copy 0x810
bytes from the accumulator to the saved output, release r15 via 5d347e0,
then release the saved options at rsp+0x30 via 5d34d20. The seven call
sites in each tail log are fold, four memcpy sites, cursor release and
options release. There is no separate status call in this interval.

## Interpretation and limits

Wrapper names use the [native block read bindings](../RE-009-node115-native-block-reads/README.md)
and the order of seek, key comparison, value decoding and advance. On
normal returns the early zero results finish with any pending rows,
whereas the late zero results skip to advance. A Rust iterator Err
cannot be identified with either branch from these observations.
The next question is which concrete iterator vtable and status behavior
apply at runtime. No claim that all branches occur on valid data, or
that helper internals, unwind paths or DB errors match the adapter.

## Replay

From repository root with work/index/node-115-fde.tsv present, Python
3.12.3, Capstone 5.0.7 x86-64 Intel detail and pyelftools 0.32.

```sh
set -e
p=research/work-items/RE-009-node115-nested-storage-013-proof
make doctor
make verify
python3 "$p/verify.py" > work/replay013
cmp "$p/offline.txt" work/replay013
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The TSV locates records. The verifier rereads PC-relative starts and
ranges in .eh_frame, walks direct branches with call fallthrough, and
checks selected operand flows and .rela.dyn. No normalization. After
the authenticated run it changes only the Es null-value displacement
in memory to the valid null-key exit. The branch check must reject it
independently of the digest. This adds static bindings only, with no
Rust build, captured execution, new window membership or gate change.

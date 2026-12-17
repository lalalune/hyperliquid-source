# RE-002 · Rust quicksort references from separate functions

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Can a second function predict the pivot and small-sort addresses in
a quicksort caller? The [earlier comparison](../RE-002-node115-quicksort-triples-link/)
placed 65 singleton callers and found multiple candidate pairs for
307 more. This [replay](rebuild.py) covers those 307 plus the one
deferred caller at 0x2eef110. It leaves all 65 earlier records alone.

| Stage | Equal bytes of 497,748 | Differing bytes |
| --- | ---: | ---: |
| Unlinked Rust 1.95.0 ThinLTO sections | 480,649 | 17,099 |
| Outside references only | 495,891 | 1,857 |
| Including sibling predictions | 496,430 | 1,318 |

The [placed sections](placed.bin) yield 87 complete FDE matches totaling
139,731 bytes. The other 221 sections have 437 unresolved fields.
Every differing byte is inside one of these four-byte fields. Each
unresolved field retains the compiler's zeros. No mask contributes to
a complete match. The [previous entries](previous.json) preserve all
308 original source archives, offsets, relocation pointers and digests.
These entries are stored once because duplicating them inline would put
the registry above GitHub's 100 MiB file limit.

## Placement and controls

1. Authenticate the target, locate the complete FDEs and blank **all 373**
   quicksort bodies. Recover the source functions, aliases, relocation
   geometry and addends from the compiler objects. Reuse the earlier
   outside scan for a reciprocal drift caller, unique recursive GOT slot,
   nearby Rust panic locations and helper choices within 2 MiB. The scan
   rejects any attempt to read a quicksort body. This resolves 3,826
   fields. The earlier finite report and its selected addresses are
   never inputs. An eligible helper has a complete matching compiler
   section, which may itself require searching nested sort choices.
   No extra credit is assigned for those helpers or their labels.
2. Group the 307 callers by their ordered lists of candidate pivot and
   small-sort addresses. In each of 25 groups, take every fifth address
   in ascending order starting at index zero. Decode both direct calls
   in these 71 witnesses and verify the entire witness against its
   source section with those bindings. Leave both helper fields unplaced
   in the witnesses. The deferred caller has no suitable pair either.
3. For each of the other 236 callers, predict the most frequent observed
   pair in its group. Break ties by nearest witness and then lower
   address. Freeze all predictions before comparing any of those 236
   functions. No prediction becomes a witness. This within-image rule
   was developed after exploring nearest and frequent pairs on this
   binary with strides two through five. Its success rate does not
   estimate performance on unseen binaries or identify generic types.
4. Compare the resulting bytes with the original ELF. All 149 failed
   predictions remain in [rejected.bin](rejected.bin) with offsets,
   hashes and actual differing positions in the [report](comparison.json).
   Five of those callers have one correct helper field. Retain only
   independently predicted fields that match exactly. Moving each of
   4,005 placed references by eight fails. A one-byte corruption outside
   the remaining fields fails on all 308 records.

## Offline replay

Use the [locked collections harness](../RE-002-node115-collections-monomorph-census/)
with Rust 1.95.0, GNU objdump, Python 3.14, pyelftools and Capstone 5.0.7.
The [first](replay-1.log) and [second](replay-2.log) runs used different
compiler output directories. Omit `--deps` to let the script build the
harness in a temporary directory. Only the probe is compiled. The captured
node is read as data.

```sh
p=research/work-items/RE-002-node115-quicksort-siblings
mkdir -p work/quicksort
git show a1b5a7fa6fe3bae28f26d8de5babbd1464e5e7a9:research/byte-windows.json > work/quicksort/base.json
python3 -B "$p/rebuild.py" --registry work/quicksort/base.json
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Rust code retains the [upstream notices](../RE-002-node115-std-census/rust-COPYRIGHT)
and [MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).

## Preserving the previous sort evidence

Combining the new placements with the B-tree work merged at
`3040b1dd74fc37755755396b21461d5e14aa7538` produced a 104,901,784-byte
registry. That exceeds GitHub's file limit by 44,184 bytes. The
[earlier sort inputs](earlier-sort.json) store the 909 previous candidates
from the same collections sort census in address order. They cover the
660 core sort placements, 184 reverse placements and 65 quicksort
singletons. Each registry entry refers to its original candidate by file
and row using the existing prior-candidate format. Replay recovers the
original objects from the pinned registry. All active bytes, IDs,
comparison results and evidence for those 909 functions are unchanged.

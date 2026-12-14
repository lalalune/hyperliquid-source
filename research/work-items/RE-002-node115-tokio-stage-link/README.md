# RE-002 · Tokio Core::set_stage

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static replay. The captured node did not run.

## Result

All 28 registered set_stage FDEs in the pinned ledger reproduce
11,691 of 11,691 bytes after placement. Their unlinked templates
matched 10,205. The [linked code](linked-code.bin) is packed in
address order. The [log](offline.log) records the exclusive bounds
and the [report](linked-comparison.json) retains every input, helper
choice and rejected image digest.

## Method and limits

1. Reuse archived compiler bodies and ELF field metadata from
   [runtime](../RE-002-node115-rust-tls-runtime-census/),
   [Wave 5](../RE-002-node115-rust-vendor-wave5-census/) and
   [Wave 6](../RE-002-node115-rust-vendor-wave6-census/).
   Pin all six files. The prior compiler candidates, licenses and
   negative results remain unchanged. These replays place the prior
   code without recompiling the censuses. Unrecorded destination
   symbol names remain null.
2. Exclude each complete measured FDE from its own placement.
   Use unanimous PC-relative destinations from methods with the
   same field profile for shared operands. Distinguish the copy
   helper by its two register moves before the indirect call.
   The 247-byte method shares the profile but uses this copy
   helper in both middle positions. The separate
   [builder](../RE-002-node115-tokio-builder-link/) at 0x5cf9600
   establishes the thread-local context offset for all three
   GOTTPOFF opcode variants.
3. Identify the update through slot four of each related task
   table, with slot three pointing to an earlier registered output
   method or a five-byte thunk. Slot five leads to the abort callback
   and its separate task drop. Each of the 54 tables identifies a
   payload helper and cleanup layout. The measured methods supply
   neither these edges nor the candidate helper shapes.
4. For 27 methods search the complete FDEs for cleanup variants
   with a single direct tail jump to a payload helper. Test the
   observed length and jump offset pairs (169, 111), (175, 117)
   and (47, 15), allowing the short layout to grow from 42 bytes.
   Compare the payload methods by instruction shape. Zero external
   direct branch displacements and RIP-relative memory displacements
   **only** in these ancillary helper shape comparisons. Preserve
   both digests. A second match rule requires the same set of
   indirect branch destinations and at least one common direct
   callee. Rank candidates by absolute distance to the cleanup
   from the stage method. The unique nearest matches use the shape
   rule 24 times and the shared callee rule three times.
5. The 247-byte form has two calls to one cleanup. Test paired
   204-byte Cell drops that reference a common helper in both
   paths. The closest qualifying helper comes from 0x16dc370 and
   0x16dc440. The nearest-candidate rules are specific hypotheses
   for these methods. They do not establish a general linker
   order, erased types, compiler identity or full crate equivalence.
6. [Independent verification](verify.py) checks complete FDEs,
   task tables, 285 helper bodies, every instruction field and
   every source hash. All 64 other qualifying pairs fail with
   446 differences. Moving each of 356 fields by eight bytes gives
   369 differences. One bit flipped at each of 11,691 positions
   fails equality every time. The final comparison has no masks.

## Offline replay

Run from the repository root with GNU readelf, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The two input roots are clean
exports of the pinned archived compiler data.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-stage-link
base=a33014b355f5db34786f6a688399d6d453874853
for rep in a b; do
    w=$(mktemp -d)
    git archive "$base" research/byte-windows.json \
      research/work-items/RE-002-node115-rust-tls-runtime-census \
      research/work-items/RE-002-node115-rust-vendor-wave6-census \
      research/work-items/RE-002-node115-rust-vendor-wave5-census \
      | tar -x -C "$w"
    python3 -B "$p/rebuild.py" --input-root "$w"
    python3 -B "$p/verify.py" --input-root "$w"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

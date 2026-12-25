# RE-002 #11390 • Rust personality dispatch and duplicate closures

Foundation, rust-std, Linux x86-64 node #115 ELF VAs, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 0fabb48cfd452ea9c79d00ab2fd14579238753f5. Which duplicate occupies
the indirect call at 0x5cad896?

## Evidence

Change types: non-ui

Test results: Two identical offline comparisons using Python 3.12.3,
pyelftools 0.33, GNU ar 2.42 and published Linux x86-64 rustc 1.95.0
libstd (MIT OR Apache-2.0). No build or captured execution.

    d=research/work-items/RE-002-node115-i11390-a/personality-dispatch
    python3 -B "$d/compare.py" | cmp - "$d/offline.log"
    (cd "$d" && sha256sum -c MANIFEST.sha256)

Runtime logs: offline.log includes the replayed sibling import log digest,
object hash, caller slice, table bytes, slot writers and complete code and
frame comparisons. BODY gives half-open PCs, section, input and target hex,
target SHA, raw equal count, import, slot and displacement VA. FDE gives
object offset, target FDE and CIE VAs, input and target hex and target SHA.

Proof of change: The import replay skipped four sections with two hits
each. In the already matched rust_eh_personality, LEAs at 0x5cad868 and
0x5cad88f select 0x64c3a88 and 0x64c3ab8. The first path jumps over the
second to ff5028. Match the object PC32 destinations to the two 48-byte
tables and join each absolute object relocation to its RELATIVE writer.
Both +32 and the called +40 reference one closure. Only +24 references
the FnOnce shim. The slot assignments reject the opposite permutation
even though both code candidates pass independently.

## Implementation and comparison

Each wrapper dereferences rdi twice and tail jumps through a unique
GLOB_DAT import. GOTPCREL = slot minus field VA minus four. Across four
complete FDE extents, 36/48 unlinked bytes and 48/48 placed bytes agree.
CIE distance and PC-relative start placement reproduce 80/80 FDE bytes.
No masks. Wrong GOT neighbors, table header, instruction and frame
mutations fail. The tables and caller already have catalogue evidence.

## Results and limitations

Controller candidates for in-place upgrade from 9 to 12 bytes each in
node115-alt-seq-tuples-w2-{5c81930,5c81940,5c824f0,5c82500}. Correct
5c824f0 to the text-base FnOnce shim named in BODY. Review four logged
frames separately. No duplicate code credit or gate. No direct execution
of +24 inferred, no dynamic loader or whole-ELF claim. Next resolve the
remaining duplicate stdout lock guard through its libstd callers.

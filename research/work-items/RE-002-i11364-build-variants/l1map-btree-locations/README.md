# RE-002 #11364 · BTree cleanup edges and panic locations

Foundation, Linux x86-64 node #115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 0ccbde2e003116a0d0ac928ce02c10bcdf059b10. Static observation.

## Reproduce

Run at the repository root with Python 3.12.3, Capstone 5.0.7 and the
sibling visitor harness (locked offline Cargo release, ThinLTO, rustc
1.95.0, saved intermediates, v0 names, unresolved link allowance).
First command regenerates the cached objects used here. One build,
two comparison runs. No captured execution.

~~~sh
p=research/work-items/RE-002-i11364-build-variants
bash "$p/l1map-visitor-frames/build.sh"
b=$p/l1map-btree-locations
python3 -B "$b/compare.py" > work/i11364/tree.out
cmp "$b/compare.log" work/i11364/tree.out
(cd "$b" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

- Change types: non-ui
- Proof of change: Six previously untested outgoing BTree bindings from the two sibling drop roots now have full object comparisons and their six panic calls have location data comparisons.
- Test results: Repeat output matches. Truncated code or LSDA and one-byte-shifted source paths fail comparison. Four negative text results retained.
- Runtime logs: [Static replay](compare.log) includes caller instruction VAs, symbol, object section and offset, size, both bodies and raw CIE/FDE records, masks, LSDA bytes and call-site tuples (offset, length, landing offset, action). Location rows give VA, target and object bytes, object section/offset pairs for descriptor and path, resolved path VA, file, line and column.

## Implementation and comparison

Join actual E8 operands from 0x2782480 and 0x5b0bda0 to unique named
definitions in this build. Use four-byte object relocation masks only.
Compare CIE personality and PC-relative FDE fields by referent, retaining
all CFA bytes. All four LSDAs match literally (70 bytes, no type table).
Intervals below use ELF VAs and exclusive ends.

| User path | Validator path | Visitor build |
| --- | --- | --- |
| 0x246e3a0..0x246e42b | 0x5242510..0x524259b | Both match outside one call displacement and have equal unwind without LSDA |
| 0x2447f90..0x244833a | 0x51dc470..0x51dc81a | Both dying_next bodies and CFA programs differ |
| 0x247c0f0..0x247c441 | 0x5242a80..0x5242dd1 | Both bodies differ despite equal unwind |

Each short drop calls its own dying_next, independently reached from
the corresponding root. All four longer functions have a 13-byte LEA
and call region with a cleanup entry at the final UD2. All four pass
navigate.rs line 600 column 48. Both dying_next functions have a second
region at +923 (call at +930 after the LEA) with zero
landing offset, passing line 198 column 39. All six resolve through
0x64df830 to 0x1680c10, consistent with the object unwrap_failed symbol.
Four distinct 24-byte descriptors agree literally, including zero pointer
storage. Resolve the object absolute relocation and target dynamic slot
separately to the same 95 path bytes at target 0x43a956.

## Results and limitations

All six already occur in bulk results and text coverage. These negatives
concern this specific visitor build. No new registration or gate.
Concrete types, allocator closure and whole-section placement remain open.
Next compare alternative definitions for the unmatched drop destinations.

# RE-002 #11364 · Which L1Map cleanup callees match their Rust drop frames?

Foundation across modules, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Workspace d494bad0dd69dde9d835fb6beaeb3101685c0e56, saved harness objects
from 7f21f18d2f99514a8d8d5c84635931ecb883bada.

## Reproduce

From repository root, Python 3.12.3 and Capstone 5.0.7. Reuse the
l1map-visitor-frames post-ThinLTO objects or regenerate with the first
command. The sibling script specifies locked offline Cargo, rustc 1.95.0,
release profile, 64 CGUs, v0 symbols and unresolved link allowance.
Static only, one build, two comparisons.

~~~sh
p=research/work-items/RE-002-i11364-build-variants
bash "$p/l1map-visitor-frames/build.sh"
b=$p/l1map-drop-frames
python3 -B "$b/drop.py" > work/i11364/drop.out
cmp "$b/drop.log" work/i11364/drop.out
(cd "$b" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

- Change types: non-ui
- Test results: Repeat output agrees. Each accepted candidate rejects first-byte mutation, truncation, shortened CFA and, when present, final LSDA bit flip. Base catalogue-check failed on changed RE-002-i3929-rmp-map-seqs/records.json digest outside this packet.
- Proof of change: The sibling resume walk left other calls unresolved. 327 distinct E8 drop sites lead to 169 ELF VAs. 239 sites admit a matching callee under at least one caller candidate. Separately 192 indirect calls request _rjem_sdallocx and resolve via GOT to 0x635de30. Its implementation remains unchecked here.
- Runtime logs: [drop.log](drop.log) groups by destination with prior membership and candidate names. Call rows give caller, VA, bytes and zero-based name indices. Target rows contain size, code digest, CIE/FDE/LSDA VAs and raw hex. Object rows give name index, object, section, offset, size, digest, code match bit, unwind result, three raw records and relocation triples (offset, type, addend). A dash denotes absent LSDA. Registered rows include both bodies.

## Implementation and comparison

Join reachable calls by actual destination, then look up all definitions
of each proposed relocation symbol in the visitor build's alt_state_decode
objects. Count each destination once. 349 candidate pairs match and 113
fail. Across 169 placements there are zero raw-equal bodies, 121 equal
outside four-byte PC32/PLT32/GOTPCREL operands (15,648 code bytes), and
48 without a match. 30 matched placements admit multiple symbol names.
This does not identify concrete Rust types uniquely.

All accepted placements agree on resolved CIE personality, FDE range and
CFA including padding, with CIE pointer, initial PC and LSDA pointer
compared by referent. Target FDEs total 8,804 bytes. 83 LSDAs agree
literally over 1,529 bytes with no positive type entries. Others lack
tables on both sides.

## Results and limitations

119 matches occur in the union of the bulk and build-variants results.tsv
by start. Carry these two additional bindings to the controller's next join.
Both source bodies agree exactly with their existing registry slices.

| Existing ID | ELF interval, end exclusive | FDE | LSDA | Example caller instruction |
| --- | --- | --- | --- | --- |
| node115-p02-decode-2782480 | 0x2782480..0x278258e | 0x113b178 | 0x234bc4 | 0x27b7103 |
| node115-harness-rematch-05-5b0bda0 | 0x5b0bda0..0x5b0be78 | 0x13b36c4 | 0x3f1a34 | 0x59cc2bc |

Both call 0x63f0a50 and dispatch panic via 0x64df4c0. Operand rows
preserve six distinct direct BTree destinations across these functions.
Next test their full frames against the named object definitions.
No new text registration or gate. The 48 negatives concern only the
tested candidates. Outgoing helpers, data, final placement and whole
section equality remain open.

# RE-002 #11364 · L1Map visitor unwind records

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference revision `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
This is a static comparison of the independent Rust workspace and Cargo.lock in
`research/work-items/RE-001-node115-foundation-l1-map-serde-visitors/harness`.

## Reproduce

From repository root with Python 3.12.3 and rustc 1.95.0 (59807616e),
use a fresh work/i11364/out directory. The script uses locked offline Cargo,
the workspace release profile (ThinLTO, 64 CGUs, checked overflow), v0 names,
saved temporaries and the original unresolved-symbol linker option. No node,
visor or linked harness execution. One build, two comparison passes.

```sh
d=research/work-items/RE-002-i11364-build-variants/l1map-visitor-frames
bash "$d/build.sh"
python3 "$d/frames.py" > work/i11364/replay
cmp work/i11364/replay "$d/frames.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

- Change types: non-ui
- Test results: Build succeeded. The replay checks full code and FDE extents, rejects a code bit flip and one-byte truncation per placement, detects truncated CFA data and a flipped last byte in each LSDA. Run with assertions enabled.
- Proof of change: 17 of the 223 registered census starts already occur in the bulk or build-variant results.tsv files. The other 206 now have individual comparisons. Of these, 205 records agree after pointer resolution. At 0x59cbfa0 the object FDE is 88 bytes versus 84 in the target, with four extra trailing DW_CFA_nop bytes. Keep this as padding. All 204 LSDAs agree raw, including 1,211 site entries and the negative filter lists in 96 functions. There are no positive type entries. The zR frames at 0x2814490 and 0x59c69e0 have no LSDA on either side.
- Runtime logs: [frames.log](frames.log) contains the digest, one JSON record per ELF VA and totals. The three-element arrays give CIE, FDE and LSDA in order. va gives target addresses, native and objects give complete record hex. Sites are start offset, length, landing offset and action. Symbols preserve candidate alternatives. The matching census row by start provides both code hashes, exact masks and raw body offset in the sibling packet's bodies.bin.

## Implementation and comparison

The comparator requires the registered object body digest and relocation offsets,
kinds and addends. Only 3,112 four-byte PC32, PLT32 and GOTPCREL operands
are excluded. Of 163,542 code bytes, 151,994 agree raw. Zero whole bodies
agree raw, 206 agree outside relocations, zero unmatched. For example the call
at 0x2789575 is e8 d6 fd 62 ff to 0x1db9350 under the first cleanup range
of 0x27894f0. The target CIE zPLR personality slot resolves through the
shared comparator's rust_eh_personality binding at 0x5cad7b0.
Compare the CIE after resolving its personality, FDE back-reference by CIE
content, initial location by code binding, and augmentation pointer by table.
Keep range and CFA bytes including padding. No type fields were masked.

## Results and limitations

These are observations about the selected post-ThinLTO objects. Identical
code can have different callees or types. Helper identity, data, vtables,
final placement, inter-table padding and all three whole-section comparisons
remain open. No new text registration or gate requested. Carry the 205 equal
and one padding result into the next address join. Next trace each nonzero
landing pad and compare the calls at negative-filter destinations.

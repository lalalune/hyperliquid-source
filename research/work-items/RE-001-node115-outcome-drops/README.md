# RE-001 #3929 · The remaining 472-byte ABCI receiver

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VAs, exclusive ends. Static analysis only. Reference f1027c6834
with the [bound fields](../RE-001-node115-bound-fields/) and
[Oracle receiver](../RE-001-node115-oracle-receiver/) packets.
ABCI research allocation, rust-core dependency. No gate change.

## Evidence

Of the five descriptor drops left unassigned in dispatch.tsv, the last
was the 0x6478440 slot loaded at 0x3d1cbf8. Its method at +24 is
0x3b84370. The drop at 0x3d11ee0 also has a Foundation caller at
0x3bf8ef6 inside 0x3bf6950. The [SpotMeta analysis](../RE-007-risk-spot-meta-drop/)
identified OutcomeTracker at 0x302fa40 but emitted 1,071 bytes.
Here the two calls at 0x3026b87 and 0x3026e36 pass RBX+72. This
is the same offset as the projection through 0x6478440. All three
1,994-byte parents call the corresponding cleanup at +0x4e7 and
+0x796. The parent bodies are outside this comparison.

| Parent | Start | End | Raw | Fixed |
|---|---|---|---:|---:|
| 0x30266a0 | 0x302fa40 | 0x302ff1b | 1054/1243 | 1047/1047 |
| 0x3d09ce0 | 0x3d11ee0 | 0x3d123bb | 1052/1243 | 1047/1047 |
| 0x3f39200 | 0x3f42440 | 0x3f4291b | 1049/1243 | 1047/1047 |

[check.py](check.py) uses the 21-field projection in the pinned
[layout](../RE-001-node115-bound-fields/layout.json) and checks the seven
owning descriptor headers in #115. The two 32-byte collections at
+288 and +320 release compact arrays of stride 152 and 104. The set
at +440 comes next. The last four projections are 72-byte IndexMaps
at +0, +72, +144 and +216. The two plain maps use 24-byte entries.
The third has 160-byte entries. Its cleanup 0x3da54c0 frees buffers
at +0, +32, +64 and +88, in agreement with the earlier
[collection study](../RE-002-node115-collection-drop-layouts/).

## Implementation and comparison

[field.rs](field.rs) preserves those four buffer offsets with strings.
The 120-byte entry in the last map has a 104-byte layout substitute.
Its payload destructor differs. Types, including keys, are hypotheses.
The name OutcomeTracker comes from the SpotMeta study. No uniqueness
claim follows from destruction order. [build.sh](build.sh) uses the
Wave 20 lock for indexmap 2.7.1 and hashbrown 0.15.2. Two ThinLTO
builds with 16 CGUs match. Four CGUs give 1,092 bytes.

Three of 20 FDEs of this size match [one STT_FUNC](bodies.bin)
outside 49 four-byte RELAs each. The 147 fields are PLT32 calls,
GOTPCREL indirections or PC32 Locations with addend -4.
The ordered destinations select a unique copy. Six distinct cleanup
functions per copy also qualify, as does 0x3da54c0. No additional
credit for those 19 checks. [census.json](census.json) records raw
differences, fields, bindings, frames and controls. CIE, CFA and
exception tables allow symbolic personality versus 0x5cad7b0 and
terminal CFA zero padding. Shortening the range or changing a fixed
opcode fails. Flipping a bit in any operand passes masking and changes
the decoded destination.

Each IndexMap uses the Location pair 0x647a820 and 0x647a910.
Both the object and target point to paths ending in
/hashbrown-0.15.2/src/raw/mod.rs, at 2489:9 and 169:43 respectively.
Directory prefixes and lengths differ. Only the suffix and coordinates
are compared. Slot 0x64df520 resolves to 0x1681da0. These checks do
not establish data identity. [offline.log](offline.log) lists the
five unequal-size helpers and the 692/706 fixed-byte result at
0x392f8e0. The other caller and helper implementations, link placement
and transitive identity remain open.

## Inventory

Three disjoint dependency windows, 3,729 bytes, one compiled shape
and three binding sets. Zero raw-equal bodies. Three relocation-qualified.
[inventory.log](inventory.log) shows a direct and a table reference
to the same target. Count it once. The [eight-component proposal](../RE-001-node115-map-drop-owners/)
stays at 10,040 starts, 9,795 aligned and 245 outside. External
unregistered destinations fall from 985 to 984 on this snapshot.
All five prior unassigned slots now have compiled dependency evidence.
Next resolve the 237 versus 213 byte payload at 0x3d94d60 against
the independent QuestionSpec comparison.

## Reproduce

Bash from the repository root, Linux x86-64, Rust 1.95.0, Python
3.12, Capstone 5.0.7 and pyelftools 0.33. Retain the Oracle replay's
leaf-a, leaf-b and out/edges.jsonl under the same work directory.

```bash
set -euo pipefail
p=research/work-items/RE-001-node115-outcome-drops
q=research/work-items/RE-002-node115-wave20-vendored-deps-census/harness
cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu --manifest-path "$q/Cargo.toml"
for i in a b; do
    bash "$p/build.sh" "$w/leaf-$i" "$w/tracker-$i"
    python3 -B "$p/check.py" "$w/tracker-$i" | diff -u "$p/offline.log" -
done
python3 -B "$p/inventory.py" "$w/out/edges.jsonl" | diff -u "$p/inventory.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
python3 -B tools/byte_window_overlaps.py
make verify reproduce catalogue-check
```

Initial export appends --write to check.py and --register to
register.py before make catalogue. All three rows go to dep-rust-core-02.

## Registration

0x302fa40, 0x3d11ee0, 0x3f42440 were registered on main first, in
`research/byte-windows/p06-outcome-tracker-drop.json`. That entry stays the single
candidate for each extent. The comparisons here are a second, independent
rebuild and add no registry row (`SUPERSEDED` in register.py).

# RE-001 #3929 | Seven clocked record writers and eight component inventories

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses below are ELF VAs. Registry and mapping snapshot
`b924a526e155a5cdc4aa90a9a8b538c2a60e07cf` plus the comparisons in
[scopes.py](../RE-001-node115-error-object-tables/scopes.py) and this packet.
Static reads and compilation only. No gate requested.

## Evidence

All seven members of the normalized instruction family at 0x4e3dda0 have
516-byte FDEs, one direct incoming call each and no recovered relocated
function pointer. Each caller instruction below is an E8 whose signed
operand selects the given start. The common body takes a time result
pointer in RDI, a writer in RSI and a borrowed record in RDX. It obtains
a fresh UTC reading through 0x64e0990 → 0x1629690 and retains the
twelve-byte result. It pairs a copy with the input pointer at stack
+0x78/+0x88. Rollover at 0x1546570 precedes the check of the optional
liner at writer +0x48. On replacement it calls 0x14c3b30 and drops
the old state at 0x4e507b0. Both normal and unwind paths copy the new
80 bytes. The active path calls the record-specific writer at +0x15c,
updates +0x9c and checks both +0xaa and the flag reached via 0x64e0f88.
It returns the original result pointer even when no liner is active.

| Caller site | Start | End exclusive | put target | Probe / target child bytes |
| --- | --- | --- | --- | --- |
| 0x59f8e0a | 0x4e3dda0 | 0x4e3dfa4 | 0x50e8540 | 984 / 1161 |
| 0x5a7a772 | 0x4e3e230 | 0x4e3e434 | 0x50e8120 | 981 / 1043 |
| 0x5a77d13 | 0x4e3e890 | 0x4e3ea94 | 0x50dfef0 | 1074 / 1331 |
| 0x5a78368 | 0x4e3f110 | 0x4e3f314 | 0x50e62e0 | 1101 / 1151 |
| 0x5a780a6 | 0x4e3f550 | 0x4e3f754 | 0x50e4180 | 1162 / 1351 |
| 0x5a78751 | 0x4e3f970 | 0x4e3fb74 | 0x50e1ef0 | 1343 / 1526 |
| 0x5a3971b | 0x4e3fe00 | 0x4e40004 | 0x50e50b0 | 501 / 578 |

Foundation ownership is inferred from the shared rolling writer, its
state transitions and independently identified inputs. The first six
instances reach consensus callers with panic Locations in network.rs,
rpc.rs or server.rs. The seventh comes from node/src/node.rs. Count the
generic writer once per physical interval under foundation. No extra
consensus or runtime count. The first two child writers call the same
Result serializer 0x59f6ce0. The fifth and sixth call 0x4faea70 on
the present branch of an optional status. The seventh already has a
[tuple writer comparison](../RE-012-node115-tuple-line-writers/README.md).
Keep that stronger result. The other six unequal child extents remain
open for identity. Two further inputs to 0x14c38a0 from mempool
(0x25ed1c0 and 0x25eeb10) lack this wrapper and are excluded.

## Implementation and comparison

The Rust probe extends the repository's MIT RE-012 JSON writer and
[liner inputs](../RE-001-node115-liner-inputs/) with [diag.rs](diag.rs)
and [hex.rs](hex.rs). The seven different Rust types are compilation
fixtures. The element names, exact types and inner encoders remain
inferences. In particular, the socket hypothesis uses the tag test
at 0x5114924 and two stack formatting paths. No equivalence claim for
their output. The shared implementation compiled into seven distinct
symbols in a single ThinLTO build with twelve node codegen units. Each
has its own relocation to a different emitted put symbol. The equal
unplaced text alone cannot distinguish the seven. [census.json](census.json)
retains target bytes, relocations, symbols, callers, FDEs, LSDA and
negative child bodies. [bodies.bin](bodies.bin) concatenates the
unmodified object sections at the recorded source offsets.

3,318 of 3,612 bytes agree raw. All 3,304 fixed bytes agree. The
only exclusions are 77 four-byte PLT32 or GOTPCREL operands with
addend -4. The comparator checks opcodes, symbol roles and target
destinations, including the five RELATIVE slots. Destinations come from
target analysis. No linked-byte credit. The callee at +0x15c is a
role assignment, with mismatching child extents explicitly preserved.
Every one-byte bit flip, truncation, extension and sibling substitution
fails. A second Rust build discarding the returned time produces seven
511-byte bodies. All seven exception tables agree for 24 bytes.
Outside the CIE, PC and LSDA pointers, 0x4e3e890 has four extra
zero padding bytes and the corresponding length difference in the
object. The other six FDEs agree outside these pointers. Full helper
closure, data placement, CIE/personality, dynamic dispatch, exact Rust
types and final link remain open.

## Shared Result serializer

The two incoming calls at 0x50e8292 and 0x50e8765 both select
0x59f6ce0..0x59f6f93. Although both callers are in foundation,
the independent build identifies this body as the serde_core
Serialize implementation for Result. Keep it in dependency space.
[result.py](result.py) checks the emitted symbol, the Err and Ok
bytes at 0x93a179 and 0x93a177, calls to the same escape writer,
the different payload serializers at 0x5a72eb0 and 0x4faea70 and
nine reserve calls. [result.json](result.json) contains the complete
positive and negative object bytes and target. Raw agreement is
632/691. All 631 fixed bytes agree outside two PC32 references and
13 PLT32 fields, each four bytes with addend -4. The non-pointer
FDE bytes agree and the target has no LSDA. All 691 bit-flip probes
and both extent mutations fail.

The initial two GOT calls gave 693 bytes. A larger opaque Err
fixture and a derived Ok record give direct calls in [result.sh](result.sh).
This tests the outer Result implementation only. The branch tests
byte +8 against 2. Additional bool fields move the test to +12,
changing the fixed byte at function offset 10. Actual payload layouts,
linkage and the complete serializers remain open. This comparison
is supplemental and has no first-party registration.

## Eight-component result

These counts propose review sets. The six broad components still have
unassigned external calls. Even the narrow codec and constants scopes
require review of exclusions and unresolved edges before adopting totals.

| Component | Physical candidates | Raw | Reloc only | Placed separately | Extent mismatch | Uncompared | External targets without owner |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| foundation | 5687 | 252 | 5261 | 0 | 7 | 167 | 974 |
| serialization | 192 | 102 | 48 | 0 | 0 | 42 | 3 |
| storage | 109 | 36 | 69 | 0 | 0 | 4 | 19 |
| transport | 231 | 91 | 132 | 0 | 5 | 3 | 22 |
| node-runtime | 752 | 169 | 554 | 1 | 2 | 26 | 211 |
| consensus | 670 | 170 | 461 | 0 | 0 | 39 | 226 |
| abci | 2131 | 511 | 1604 | 1 | 0 | 15 | 456 |
| constants | 44 | 38 | 6 | 0 | 0 | 0 | 0 |

[Inventory replay](inventory_update.py) applies the existing scope rules
to this snapshot, then adds seven clocked writers and six children.
It rejects overlapping intervals. The union has 9,816 members, 1,369
raw, 8,135 relocation-qualified, two separate placements, 14 unequal
extents and 296 uncompared. These inherit prior comparisons, including
their limitations on shared bodies and placed bytes. The non-FDE
registry rows stay separate. The 192 serialization candidates follow
the codec inventory after the 0x24e8860 dependency exclusion.

* `members.tsv.gzip` gives extents, owner, status, window, normalized
  shape and shape with targets, caller and Location witnesses. Shape
  IDs are representative VAs across the scanned image.
* `external.tsv.gzip` lists 92,543 observed edges leaving each set
  with source, instruction, kind, destination, slot and attribution.
  Address columns are hexadecimal. Edges include data and potential
  table dispatch. They need not be taken at runtime.
* `frontier.tsv.gzip` gives the 1,846 distinct destinations absent
  from the eight sets, full-FDE registry and shared comparison. Of these, 772 have
  callers confined to one set, eight have multiple sets, 424 have
  other callers or unconsumed slots, 606 have other source Locations,
  24 have a single path or entry lead and 12 have conflicting leads.
  Caller agreement alone cannot exclude a library generic. No such
  lead automatically adds a member. Per-set counts can intersect.
* [counts.json](counts.json) records uncompressed hashes, shape counts,
  remaining indirect sites and unresolved branch counts. A missing
  branch can include an import or an intra-function decoding gap.
  No completeness claim for missing frames, virtual calls or data.

## Reproduce

From the repository root with full Git history, Python 3.12.3,
Capstone 5.0.7, pyelftools 0.33 and Linux x86-64 rustc/Cargo 1.95.0.
[build.sh](build.sh) uses the pinned RE-012 lock and vendored sources,
release ThinLTO, overflow checks, save-temps, three jobs and offline
locked mode. Neither target nor probe runs. Reuse the digest-checked
scan if present.

```sh
d=research/work-items/RE-001-node115-clocked-writers
mkdir -p work
python3 -B research/work-items/RE-001-node115-eight-way-closure/scan.py
python3 -B "$d/census.py" > work/clocked.log
diff -u "$d/offline.log" work/clocked.log
scratch=$(mktemp -d work/clocked.XXXXXX)
bash "$d/build.sh" "$scratch"
bash "$d/result.sh" "$scratch"
python3 -B "$d/result.py" "$scratch"
python3 -B "$d/inventory_update.py" > work/clocked-inventory.log
diff -u "$d/inventory.log" work/clocked-inventory.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Next compare 0x50e8120 and 0x50e8540 using the same Result
specialization while distinguishing the range reference from the
extra address field. Resolve the large Err payload at 0x5a72eb0.

# RE-015 #3909 duration tree iterator and caller identities

Global configuration, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 0ddb0a389aa0624e4579c8dd89838cc7964451c7. Independent MIT probe.
Existing compiler input RE-002-node115-rust-tls-runtime-census retains
rust-alloc sysroot provenance and upstream terms (MIT OR Apache-2.0).

## Evidence

Change types: non-ui

Proof of change: duration-ring excluded the INT64_MIN backing. The
foundation census identified three copies of BTreeMap Iter::next but
left the relocation operands and duration callers separate. The rows
below join those results, checking every listed E8 in its caller FDE.
All coordinates are ELF VAs in hex. See duration-owners for field edges.

| Direct and stream call sites | Iterator FDE, exclusive end | Pair writer | Location pair |
|---|---|---|---|
|2209893,2265873|0x238a6a0..0x238a8ca|2288020|642fbc0,642e318|
|4135553,4191193|0x37ce450..0x37ce67a|41be5b0|646ebd8,646aa60|
|528bde3,529a178|0x5140ab0..0x5140cda|5319a20|64a3718,64a2068|

At 2e49365 NEG overflow selects the alternate backing. A null root
forces zero remaining. Otherwise the root, height and length enter the
iterator. 22097f4 sends tag 2 to the ring path. The other branch calls
238a6a0, testing RAX before 220981b or 22098b5. In the stream path
2265878 saves RAX/RDX in R13/RBX for RSI/RDX at 22658be.
The helper tests remaining at +40 before decrement. First descent uses
child zero at +220, node count at +21a. Exhausted leaves ascend through
+210 and parent index +218. For an internal item i, +228+8*i selects
the right child before following left edges to prepare the next cursor.
238a871..238a898 returns key base+160+16*i in RAX and value base+32*i
in RDX. The two regions fit eleven entries each. This establishes in-order
traversal and the separate arrays, leaving the key comparator unresolved.

## Implementation and comparison

The fresh fixed-size Rust instantiation yields 522 bytes twice, short
of 554. An exploratory forwarding function also gave 538 at -O. Neither
is used as matching code. The probe supplies the two ordered 24-byte
location records and the 95-byte navigate.rs path. All six target records
agree before relocation and each R_X86_64_RELATIVE points at 0x43a956.
Locations are 534:47 and 161:36. The two compiler GOTPCREL references
name unwrap_failed. Target slot 0x64df830 resolves to 0x1680c10..0x1680c29
which presents the corresponding 43-byte message at 0x46e992.
The downstream panic call through 0x64df730 is outside the comparison.

For code use the existing rustc 1.95.0 compiler bodies at offsets 52421,
73426 and 101327 in the census bodies.bin. Their identical hash and
symbol reflect shared code generation, without identifying the upstream
application as tracing_subscriber. Apply recorded PC32/GOTPCREL at
527/533/542/548 as location or slot VA minus four minus field VA.
The placement map comes from decoded target references, checked against
record content and relocation destinations. This verifies placements
conditional on those addresses. No independent linker layout is claimed.

## Reproduce

From root with work/ available, Python 3.12.3, Capstone 5.0.7 detail,
GNU objdump 2.42 and rustc 1.95.0 --edition=2021 --crate-type=lib -O
--emit=obj. No Cargo dependencies or target execution.

```sh
d=research/work-items/RE-015-spot-mark-callers-115
for f in duration-ring duration-tree; do
  python3 -B "$d/$f/replay.py" | cmp - "$d/$f/offline.log" || exit 1
done
rustfmt --edition 2021 --check "$d/duration-tree/iter.rs"
(cd "$d/duration-tree" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: offline.log includes both build relocation listings,
standalone negative bytes, target FDE hashes and instructions, selected
caller slices, raw compiler bytes, data and relative relocation records.

Test results: 16 differing bytes per body before placement. After placement
3/3 complete helpers match (1662/1662 bytes, zero masks). Four individual
wrong destinations, swapped locations and one changed instruction per
body all fail comparison. No additional registry bytes or gates requested.
Retain the three existing foundation rust-alloc windows. Next determine
the comparison used to order pair versus scalar keys at insertion.

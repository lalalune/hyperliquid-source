# RE-006 #3915 · Separating the six UserStateSerde readers

Orderbook, Linux x86-64 hl-node #115, artifacts/node/115/hl-node
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 8601f56194. Static analysis only. New work MIT. No gate change.

## Evidence

The [original MIT Rust harness](../RE-008-alt-book-user-state-decoders/harness/l/src/book.rs)
emits identical pre-placement text for the two markets. Both builds
reproduce the original compiler digest, 90 ELF relocations and all
six 7,583-byte .eh_frame extents. Each row below is one distinct
half-open ELF VA range, counted once. The last three columns are
the confirmed fields, residual fields and raw-equal bytes after placement.

| Start | End | Inferred market | Placed | Left | Equal |
|---|---|---|---:|---:|---:|
| 0x194c500 | 0x194e29f | spot | 62 | 28 | 7486 |
| 0x1a31200 | 0x1a32f9f | perpetual | 62 | 28 | 7484 |
| 0x3157750 | 0x31594ef | perpetual | 61 | 29 | 7482 |
| 0x31a8300 | 0x31aa09f | spot | 61 | 29 | 7478 |
| 0x4a20980 | 0x4a2271f | spot | 62 | 28 | 7487 |
| 0x4c02160 | 0x4c03eff | perpetual | 62 | 28 | 7481 |

paths.py verifies six direct calls per row from the Books call to
the reader. offline.log gives the sites in call order. As for the
middle pair in [the trigger visitor study](../RE-001-node115-foundation-rmp-trigger-rows/),
the spot inference uses a stack slot tested before the Books call,
written on success and tested again at the spot_books diagnostic.
This is rsp+0x230 for 0x1851a47 and 0x48292b7 and rsp+0x220 for
0x2fd864f. The other three Books calls share their FDE with the
PerpDex four-element diagnostic. These paths distinguish the markets
without using the reader operands.

The numeric decoder relocation at +0xc2 is GOTPCREL. For each
reader the other two of the same inferred market agree on a slot.
Spot uses 0x64e2e40 pointing to 0x3496f30, perpetual 0x64e3768
pointing to 0x34298d0. Both fit the compiled helper outside its own
relocations. Swapping the markets leaves the original masked text
unchanged but fails all six new comparisons. These predictions use
peer operands from #115. They do not predict global layout from Rust alone.

## Implementation and comparison

The original compiler bodies remain in the RE-008 packet. previous.json
freezes the six prior records. symbols.json describes both fresh sets
of RELA referents, including child body masks and jump-table arms.
frames.log checks both market objects against each FDE. The CIE
personality slot resolves via 0x64efa28. The borrowed foundation
comparator omits its PC-relative pointer, the CIE distance, initial
PC and LSDA pointer in the byte comparison and checks their roles
separately. The 212-byte exception tables agree exactly.

link.py reuses the RE-010 exchange linker and registry updater.
Each displacement is the predicted effective destination minus
the address after the field. Jump table destinations already include
the object subtable offsets. Every cell must lead to its compiled arm.
Other rules use import bindings, object bytes and pointers, panic
source positions and outside callers. The nearest of three matching
field readers at +0x1c7 must be over four times closer than the
runner-up. For the format string use the complete NUL-terminated
duplicate-field record in the merged pool. For one-byte names, scan
outside references to that record for a nearby RIP-relative load
and length one. Only b, r and u give three pools with at least ten
uses each. Match the address-sorted pools to the three reader pairs.
These are layout heuristics checked against the target. U stays masked.

Of 45,498 bytes, 43,472 agreed directly before and 44,898 after.
All six qualify with residual masks. Zero agree in full. No new
extent. comparison.json records 370 confirmed destinations, 25
refuted predictions and all 170 remaining four-byte masks (6 PC32,
164 PLT32). The other 145 had no prediction. The 24 failed unique
matches involve the set drop. One outside-caller prediction failed.
controls.log shows the unresolved map calls. The +0x2fa and +0x13e4
operands always reach the same FDE, distinct from +0x3f9. The
harness suggests the old trigger map and untriggered map respectively.
Helper identity, actual element types, transitive data and vtables,
final linkage and whole-component coverage remain open. Next resolve
the set drops through their separately instantiated tree iterators.

## Reproduce

Linux x86-64, rustc 1.95.0 (59807616e), Python 3.12.3, Capstone
5.0.7, pyelftools 0.33, assertions enabled. From the repository
root with fresh work/i83/a and b, use the locked offline harness
with ThinLTO, 16 CGUs, release overflow checks and saved objects.
Both final links fail on undefined _rjem_* allocator symbols as in
RE-008. The comparison consumes the already emitted post-ThinLTO
objects. No captured or rebuilt executable runs.

```sh
p=research/work-items/RE-006-book-user-state-194c500
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh"
python3 -B "$p/link.py" >work/i83/check
cmp work/i83/check "$p/offline.log"
python3 -B "$p/check.py" >work/i83/controls
cmp work/i83/controls "$p/controls.log"
python3 -B -m unittest tests.test_alt_state_decoders_115.BookUserStateDecoders tests.test_exchange_decoder_links_115
```

Use link.py --write --register to regenerate comparison.json, placed.bin
and the six existing orderbook entries. Then run make catalogue and
make verify catalogue-check. The replay rejects all 370 shifted
placements, 30 single-bit changes, 12 boundary changes and six market swaps.

# RE-006 #3915 · Resolving Book UserStateSerde visitor calls

Orderbook, Linux x86-64 artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base ea9be65410. Static analysis. MIT. No gate change.

## Evidence

Six complete FDEs, ELF VAs with exclusive ends. Each has 90 Rust
object relocations. After placement all 45,498 bytes agree with #115,
up from 43,472 in the objects and 45,137 in the
[preceding comparison](../RE-006-book-cleanup-194c500/). This replaces
six candidates and adds no extents. previous.json preserves their lineage.

| Reader | Market inferred from Books | Sequence visitor | Expected vtable | Added fields |
|---|---|---|---|---:|
| 194c500..194e29f | spot | 1836860 | 642e6b8 | 17 |
| 1a31200..1a32f9f | perp | 1836360 | 642e598 | 17 |
| 3157750..31594ef | perp | 2fbc7f0 | 646b4f0 | 18 |
| 31a8300..31aa09f | spot | 2fbc2f0 | 646cb30 | 18 |
| 4a20980..4a2271f | spot | 480ec70 | 64b4cf0 | 17 |
| 4c02160..4c03eff | perp | 480e770 | 64b3bb0 | 17 |

offline.log records the incoming calls, data xrefs and outgoing graph.
Each graph row gives reader, sequence visitor, optional drop, state drop,
Result drop, set drop, trigger drop, trigger reader, untriggered drop,
untriggered reader, Option reader, error drop and Expected vtable.
objects.py checks the corresponding Rust references in both builds.
The [paired decoder packet](../RE-006-book-user-state-194c500/) supplies
the two symbol maps, reader hashes, CIE checks and 212-byte LSDA results.

## Inference and comparison

These placements use target layout and peer calls. They do not reproduce
the linker independently. For each new field compute S - 4 - P from the
selected destination, then test all four bytes. No instruction edits
or residual masks. Offsets below are hexadecimal.

* Six 1,274-byte candidates match the copied-byte sequence visitor
  outside object relocations. Sorting by entry VA and assuming perpetual
  first failed on 30 fields in the middle pair (rejected.json). Sort
  instead by their optional drop at +4bb, keeping perpetual first within
  each pair. The 316-byte state drop with this same edge at +11e is
  unique. Its +12a identifies the trigger drop. Find the single 68-byte
  Result with jno at +5 to this state. This replaces the earlier use
  of the reader's +1b68 as input. No reader cleanup field selects a helper.
* Of 462 matching map bodies only one calls that trigger drop at +1a3.
  Six 231-byte Option readers call the other map type at +c0. Its drop
  shares two destinations with the optional drop. Select by drop address
  rank within the matching pair. The two maps' +a7 numeric slots agree
  with the other copies in the same market. Their +701 and the deque's
  +833 agree on the error drop, including the middle readers' +117f.
* Each of visit_bytes, visit_str and visit_newtype_struct has 351 matches.
  Their object references select the same six tables whose +18 method
  formats the 21 bytes "struct UserStateSerde". Use perpetual then spot
  by table VA. In the middle group the numeric visitor's +53 call leads
  to a second reference at +28 confirming this order.
* For each set and deque, infer the nested any_num slot at +a8 or +b8
  from reader calls in the other two groups. The current pair is held
  out. Exactly three FDEs call each slot at that offset. Choose by group
  and check the set drop too. Three outside 5,542-byte FDEs independently
  reference U, V and C at +140e, +1417 and +1432. Select the U by group.
  These are empirical ordering rules confined to this build.

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.12 with Capstone and pyelftools.
From repository root with fresh work/i83/a and b, use the locked MIT
RE-008-alt-book-user-state-decoders harness. Its build script uses four
jobs and 16 codegen units. The final link lacks the _rjem_* allocator
symbols. Only the emitted ThinLTO objects are needed. No executable runs.

```sh
p=research/work-items/RE-006-book-visitors-194c500
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash research/work-items/RE-006-book-user-state-194c500/build.sh
python3 -B "$p/objects.py" a b > work/i83/objects.out
python3 -B "$p/resolve.py" > work/i83/resolve.out
python3 -B "$p/controls.py" > work/i83/controls.out
cmp work/i83/objects.out "$p/objects.log"
cmp work/i83/resolve.out "$p/offline.log"
cmp work/i83/controls.out "$p/controls.log"
python3 -B -m unittest tests.test_alt_state_decoders_115.BookUserStateDecoders tests.test_exchange_decoder_links_115
```

Use resolve.py --write --register for the existing RE-010 registrar,
then make catalogue and make verify catalogue-check. controls.log checks
the old candidate byte-for-byte after clearing the 104 new placements,
104 wrong targets, both length boundaries and the failed ordering.
The linker checks shifts by eight for all 540 placements.

## Limits

The 2,126-byte set reader at 4a44620 differs from the 2,310-byte object.
The earlier set destructor scheduling differences and the two middle
Result error-arm differences remain. This compares incoming operands,
without claiming transitive equivalence, vtable contents beyond the
checked slots, global linkage, whole ELF identity or runtime behavior.
Next compare the six copied-byte visitor bodies and their own relocations.

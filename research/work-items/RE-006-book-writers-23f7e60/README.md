# RE-006 #3915 · Book, Levels and Slab serialization on node #115

Orderbook, Linux x86-64, artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 653946df5e on 74b44183a4. Static only. No gate change.

Can shared child calls distinguish the spot and perpetual Book writers
and reduce their relocation masks? The denominator here is 32 existing
orderbook windows, each a complete .text FDE. No new extent credit.

## Observations

These are ELF virtual addresses in hex. Pairs below list perpetual
then spot, inferred from the exchange paths described below.

| Rebuilt Rust body | Length | Group one | Group two |
|---|---:|---|---|
| Book owned | 1007 / 995 | 23f7e60, 23f8250 | 38cdbb0, 38cd250 |
| Book named | 638 / 626 | 23f7be0, 23f7960 | 38cd640, 38ccfd0 |
| Levels owned | 557 | 23f89e0, 23f8f90 | 38ce5f0, 38cdfa0 |
| Levels named | 443 | 23f8dd0, 23f8c10 | 38ce9e0, 38ce820 |
| Slab owned | 672 | 2404640, 24043a0 | 42185e0, 4218340 |
| Slab named | 383 | 2404220, 24040a0 | 4218ab0, 42181c0 |

The eight Entry writers are shared by the two collector paths per
market. In the same column and market order as above, the 552-byte
owned entries are 24048e0, 2404e90 and 4218d70, 42190e0. The 307-byte
named entries are 24050c0, 2405580 and 4218c30, 4218fa0.

The final 32 rows of offline.log give start, exclusive end, equal bytes
before and after, extent and destinations in object relocation order.
Dashes mark unplaced inputs. Each pair of builds also records the CIE
and FDE VAs, compiler FDE bytes, padding delta and placed FDE bytes.
All 64 frame comparisons have identical zR CIEs, zero padding delta and
no LSDA. The existing frame checker fixes the record length, CIE
distance and PC, compares the entire record and rejects four mutations.

## How the placement works

* The exchange writers at 2c6bee0 and 3c13960 identify the two groups.
  Follow spot_books directly and perp_dexs through +ec and +b4. Each
  Books function calls the named writer at +ef, +129 and +22d and
  the owned writer at +25b. The root's map, array and string calls,
  then map +27c to reserve, select the scalar and string writer families.
  The unnamed collector for oid_to_key shares the 312-byte helper
  reached at +16e in the 998-byte named collector. The latter also
  calls a 316-byte function at +209. The 222-byte tracker has the
  user_trackers key and a 1254-byte child. The 350-byte tracker shares
  reserve and calls an 809-byte child.
* The eight-key tables at 642f918 and 646e898 are inputs from
  [the field packet](../RE-006-book-fields-391a120/). Use its reader
  graph to find user_states map collectors and find the unique field
  calling each. The other fields are identified by literal references
  or inline key bytes plus scalar calls. No Book field call is read back
  to make these selections. For SideMap, BookOrders, levels and the
  second group's one-letter slab keys the surrounding .rodata strings
  are observed layout inputs. BookOrders occurs more than once, so
  require the occurrence within 4096 bytes of bod. Group one uses the
  e/l/n pointer table at 642f1e0. All 64 object constants are checked.
* Enumerate 1658/1589-byte collectors using the array writer and a
  692/660-byte pair call. Each pair leads back to a unique 847-byte
  collector at +17b and +225. Check their shared 548-byte child too.
  For slabs the 844-byte named and owned collectors share the 552-byte
  entry writer at +22b. The owned collector calls it at +c3 where the
  named one calls a 307-byte routine. The two resulting pairings in
  each group are printed as named/owned.
* Follow the two +c3 calls from each paired slab collector to select
  its Entry functions. The v/o key tables are at 642ee70 and 6483bd8.
  Among five 1821-byte FDEs only 25dbb90 calls the first group's
  owned unsigned writer at +ea. Among eight 1537-byte FDEs only
  4499aa0 calls the second group's writer at +105. Cross-check their
  +14a/+164 calls. The named payload writers 25db6d0 and 449a0b0 are
  unique among ten 1210-byte and fifteen 1111-byte FDEs by map calls
  at +77/+6e. Verify their array and scalar calls as well. These
  child extents and offsets are observed search constraints. For each
  format both market entries call the same payload function. OrderA
  and OrderB in the probe produce the same unplaced parent bytes with
  different payload symbols. Choose OrderA for both markets and give
  no separate credit for OrderB. These calls cannot determine market
  identity on their own.
* **Assumption and masks.** Within each group and shape, test the
  hypothesis that the two writers use different members of the
  two-element collector set. Use the lower writer VA's call as an
  explicit input, leave it masked and predict the other's call by
  elimination. This leaves eight collector masks. The 368/382-byte
  SideMap functions each call their Levels writer twice, at +c1/+e1
  or +c0/+e0. Group one has an extra 98-byte BookOrders wrapper at
  +33, group two calls Slab directly. Pair these children by their
  matched collector graphs. Use two calls from each named perpetual
  Book as inputs (+af and +177 or +16b), leaving four more masks.
  Predict the other three Books in each group using the pairings and
  the distinct-market hypothesis. Orientation inputs are printed in
  offline.log. These are conditional predictions. Swapping the
  labels of indistinguishable specializations remains possible without
  the input edges.

## Reproduce

At repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33. Use fresh output
directories. build.sh uses four jobs, separate Cargo homes, locked
offline vendored sources, release ThinLTO and saved objects. Reuse the
MIT [Wave 3](../RE-006-node115-orderbook-fde-wave3/harness/) Book
and SlabWire and [Levels and Entry](../RE-006-node115-orderbook-serde-types/harness/)
probes. SlabWire also reproduces the earlier Wave 2 raw hashes. Both
runs check the symbol bytes against each frozen candidate, including
relocation offsets, kinds and addends. No built binary is executed.

~~~sh
p=research/work-items/RE-006-book-writers-23f7e60
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh"
python3 -B "$p/writers.py" >work/i90/replayed
cmp "$p/offline.log" work/i90/replayed
python3 -B -m unittest tests.test_orderbook_fde_wave2_115 tests.test_orderbook_fde_wave3_115 tests.test_orderbook_serde_types_115 tests.test_exchange_decoder_links_115
~~~

To regenerate use writers.py --write --register then make catalogue
and make verify catalogue-check. The existing exchange decoder updater
keeps each prior candidate and changes the orderbook shard and two pins.

## Results and limits

16,970 of 18,188 bytes agree before placement. Applying S - 4 - P
to 64 PC32 and 276 PLT32 operands raises this to 18,145. Twenty-two
functions match exactly after placement. Ten match outside 12 PLT32
fields (48 bytes, 43 unequal). No unmatched functions in this sample.
The comparator rejects 18,140 one-bit mutations outside the remaining
masks, 64 extent errors, all 80 same-length substitutions and removal
of each mask. comparison.json retains the original differences, object
symbols and remaining fields. The probes have opaque child types.
Matching these callers does not establish their helpers' semantics,
original linker layout, vtable or data identity, or the full component
denominator. Next seek an independent market discriminator in the
pair and entry writers or metadata that refers to those specializations.

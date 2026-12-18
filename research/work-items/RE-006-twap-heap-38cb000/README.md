# RE-006 #3915 — running heap and TwapTracker serializers

Static orderbook analysis on Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 5fbb382cf5. New work MIT. No gate change.

## Binary observations

The 844-byte collector 0x415f880 calls 0x38cb000 three times and
0x38ca9a0 once. Its counterpart 0x4135f20 calls 0x38ca9a0 four
times. Both element writers cover complete .eh_frame FDEs, respectively
[0x38cb000,0x38cb1a1) and [0x38ca9a0,0x38cac78). The first writes
three names with lengths 15, 4, 7. The next_slice_time input starts
at +8, the user at +20, and the twap_id word at +0. The borrowed
writer loads that word at +0x135, after its conditional key write.
The second constructs the keys inline. Both pass Address to different
219-byte callees. Each serializer has a 337-byte collect_str destination.

Five tracker FDEs in the Wave 2 evidence reach the following collectors.
All addresses are image VAs. The second column lists the call site
except for 0x3d2f72c, which is a direct tail jump after popping three
registers. The last two columns give the endpoints reached through the
map collectors. See offline.log for intermediate steps and call sites.

| Tracker | Incoming | Heap collector | State | Waiting order |
| --- | --- | --- | --- | --- |
| 0x2d296a0 | 0x2895d68 | 0x2265c20 | 0x2d28a20 | 0x2d2a1d0 |
| 0x38c8100 | 0x4201208 | 0x4135f20 | 0x38c66f0 | 0x38c8f90 |
| 0x2d28e70 | 0x2896044 | 0x2230160 | 0x2d28220 | 0x2d2ac00 |
| 0x38c7bd0 | 0x3d2f72c | 0x415f880 | 0x38c7640 | 0x38c9340 |
| 0x38c8540 | 0x4200fc4 | 0x415f880 | 0x38c6d60 | 0x38c9a60 |

The first two trackers have 1,074 bytes each and the other three
766 each. For the two lower-region trackers the heap collectors reach
0x2d2be70 and/or 0x2d2c350. Those registered endpoints receive no
changes. The two borrowed middle-region tracker objects have identical
text but resolve to different state and waiting paths. The five
placements preserve the earlier candidates. No duplicate VA credit.

## Interpretation and reproduction

Use a derived three-field element with chrono NaiveDateTime, the
existing MIT Address adapter and a u64 newtype. Plain u64 gives
420 and 740 bytes with an early load. Inlining the adapter with
plain u64 gives 434 and 785. The newtype produces 417 and 728.
This supports a borrowed ID argument. The original type name,
market and crate boundaries are unknown. The tracker probes are
the Wave 3 local and external map variants. The opposite map
candidate differs at four bytes in each tracker before placement.

Linux x86-64, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7 and
rustc 1.95.0 (59807616e). From repository root, use fresh output
paths. Prepare work/i75tw via the RE-006-twap-state-2d28220 build
or run the first command below. This copies the sibling MIT harness
and uses locked offline release builds with ThinLTO, overflow checks
and four jobs. Do not run the executables.

```sh
bash research/work-items/RE-001-node115-residual-twap-orders/build.sh work/i75tw
p=research/work-items/RE-006-twap-heap-38cb000
bash "$p/build.sh" >work/heap-build.log 2>&1
python3 -B "$p/heap.py" >work/heap-check.log
cmp "$p/offline.log" work/heap-check.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_orderbook_fde_wave2_115 tests.test_orderbook_fde_wave3_115
```

Use --generate to write both blobs and windows.json. Use --register
for the existing shard registrar and byte_windows_io. Then make
catalogue and make verify catalogue-check. Each blob uses the offsets
in windows.json. The heap comparison uses the paired named CGUs.
For the trackers require both builds to reproduce all four selected
writer sections, keys, relocation tuples and frames using the extractor
in RE-006-i3915-tracker-link. Validate the state and waiting endpoints
against the orderbook shard.

## Results and gaps

Of 5,591 bytes, 5,316 agree directly. All agree after 80 target-assisted
ELF RELAs using S - 4 - P. No final mask. Check the common zR CIE and
each complete FDE after rebasing the PC and CIE distance. No padding
change or LSDA. Reject a low-bit change at every byte, short and long
bodies, altered frame fields and cross-wired map targets.

For the two new heap writers the map, array, reserve and collect_str
controls agree outside their own relocation slots. The two unsigned
integer helpers and write_str differ in extent. Both address adapters
differ at 102 bytes outside those slots. RE-006-twap-state-2d28220
has separate newtype witnesses. Wave 3 uses opaque elements. Its
1,292- and 1,569-byte heap collectors differ from the native 844-byte
collectors. Its 1,055-byte maps differ from every observed native map
collector. The paired sections, lengths and hashes appear in the log.
A second paired build replaces collect_map with collect_seq for both
hybrid iterators in a scratch copy. All four tracker texts remain
identical before placement. Their two collection calls now name
670-byte sequence writers. Every native state and waiting collector
starts its calls with a write_array_len destination. This supports
sequences of pairs. The tracker comparison alone cannot distinguish
a map from a sequence. Both probe families miss the collector bodies.
The graph checks do not resolve compiler identities of nested collectors or prove heap invariants.
No transitive helper, data, vtable, global linkage or whole-node claim.
Next compare the two state collectors at 0x41320d0 and 0x4187e90
with their distinct 1,740- and 2,575-byte extents.

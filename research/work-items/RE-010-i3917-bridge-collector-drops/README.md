# RE-010 #3917 | Which drops does the withdrawal collector actually call?

Bridge, Linux x86-64 node #115, SHA-256 of `artifacts/node/115/hl-node`
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree d9bc8fcea537926e30c5c48637aa8343e5614d56. Static comparison
of the 104-byte withdrawal row collector and both cleanup paths.

## Evidence

The [digest probe](../RE-010-i3917-bridge-digest-rows/) stopped at the
collector. The [iterator probe](../RE-010-i3917-bridge-vote-drops/)
established the tree destructor separately. Here the collector build
reaches that same 1,797-byte tree layout and the 294-byte deque drop from
both the slice and its 204-byte cleanup. The vector build reaches them
through another 204-byte cleanup. A third build with additional typed
collectors reproduces both paths together. All addresses are ELF VAs. The target
call at 0x388d4b0 +45 reaches 0x3dd51f0. Offsets below are decimal,
measured to the first byte of each rel32 displacement.

| Start | FDE bytes | Matching configurations | Internal calls by field offset |
|---|---:|---|---|
| 0x3dd51f0 | 1225 | collector, joint | 1055,1066,1160 → 0x4531b70, 1188 → 0x3d8b9d0, 1207 → 0x3d8ca90 |
| 0x3d8ca90 | 196 | collector, joint | 85,96,158 → 0x4531b70 |
| 0x4531b70 | 292 | all three | 131 → 0x393b100, 161 → 0x4590880, 269 → 0x4530f10 |
| 0x4530f10 | 204 | all three | 91 → 0x4590880, 154 → 0x393b100 |
| 0x3d8b9d0 | 86 | vector, joint | 8 → 0x3da3970 |
| 0x3da3970 | 308 | vector, joint | 142 → 0x393b100, 169 → 0x4590880, 285 → 0x3d8a730 |
| 0x3d8a730 | 204 | vector, joint | 91 → 0x4590880, 154 → 0x393b100 |
| 0x393b100 | 1797 | all three | 28,105 → 0x39061a0 |
| 0x4590880 | 294 | all three | 126,174,221,254 → 0x452dd80, 270 → 0x4533ad0 |
| 0x4533ad0 | 116 | all three | 46,93 → 0x452dd80 |
| 0x452dd80 | 330 | all three | 151 → 0x3911120, 279 → 0x3909ff0, 312 → 0x4536a60 |
| 0x4536a60 | 139 | all three | 119 → 0x3909ff0 |
| 0x3911120 | 938 | all three | none |
| 0x3909ff0 | 834 | all three | none |
| 0x39061a0 | 938 | all three | none |

[records.json](records.json) stores the full ranges, bytes of the caller,
RELA, target operands, linked text and addresses, exception tables, CIEs
and FDEs. [bodies.bin](bodies.bin) stores unmodified STT_FUNC bytes once
per VA, indexed by offset. [offline.log](offline.log) gives the raw and
unmasked equal counts, field counts and LSDA lengths by VA.

## Implementation and comparison

[collector.py](collector.py) combines the MIT digest probe with the typed
vote roots and [context.rs](context.rs). The model uses a digest as the
inner key, a 96-byte digest and votes pair, and an uninhabited second
voter type. The names and types are inferred. The extra deque and vector
method pointers select codegen context only. No claim is made that the
node used those roots or these original build flags.

The checker selects the typed collector symbol once per build and follows
actual object relocations before stripping compiler suffixes for display.
It verifies each direct internal call again after a shared link without
placing any function at a target address. Equal object text at 0x4530f10
and 0x3d8a730 is one layout. In both vector and joint builds the two incoming calls
resolve to distinct linked symbols and swapping them fails. The entry
points, trailing bytes, lengths, omitted fields, addends, linked call
displacements, CFI and exception tables have mutation controls.

Only actual four-byte RELA fields with addend -4 are masked. Target GOT
slots and pointees, unwind PLT destination and panic location data are
checked. CFI programs are compared after resolving frame pointers and
ignoring trailing zero padding. The personality slot is checked where
present. External helper implementations, final ELF placements and
global exception table boundaries remain open.

## Results and limitations

* Collector configuration matches 12 complete FDEs (7,303 bytes). Its
  vector cleanup at +1188 is 92 bytes against 86. It calls a separate
  slice copy at +20 (recorded as -1 and alternate_slice), where the
  target calls the vector destructor at +8.
* Adding vector insertion roots matches 13 FDEs (6,480 bytes). The
  collector shrinks to 693 bytes against 1,225 and the deque iterator
  cleanup grows to 203 against 196. All three unequal extents are kept
  in full under unmatched and excluded from aligned comparisons.
* The joint build retains the collector configuration and roots nine
  additional VecDeque-to-Vec conversions on inner and voter rows. It
  matches all 15 physical FDEs, 14 object layouts and 32 internal call
  fields. Zero raw-equal bodies. 7,517/7,901 bytes agree raw and
  7,501/7,501 agree outside 100 RELA fields. Each target address is
  counted once across the three builds. All windows already
  have registry entries. No additional credit or gate change.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
GNU ld 2.42, Python 3.12.3 and pyelftools 0.33, run the following.
The script uses rustc directly with the flags in offline.log and no Cargo
dependencies. It builds each configuration twice under work/, links for
inspection only and compares all outputs to the saved evidence. No target
or probe execution is required.

```sh
p=research/work-items/RE-010-i3917-bridge-collector-drops
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/collector.py" > work/collector-drops.log
cmp "$p/offline.log" work/collector-drops.log
```

Next extend the joint comparison upward to 0x388d4b0 and check
whether its +45 call reaches this collector in the same linked image.
The present comparison binds that incoming edge only in the target.

## Follow-up | Do promotion and sort call the same collector cleanup?

RE-010 #3917, same #115 digest above. Reference tree
0e51dcf52ae6fa8be9fcea0d9c7f7b0dab92a572. The earlier link established
the collector and both of its cleanup paths. The new comparison starts
one call higher, at the 475-byte withdrawal promotion. All locations
below are ELF VAs, with decimal offsets to rel32 fields.

### Observations

* At 0x388d4b0, +45 calls 0x3dd51f0, +280 calls 0x3da3970, +346
  calls insertion sort 0x43752e0 (476 bytes), and +380 uses GOT slot
  0x64e9008 for 0x36e48d0 (284 bytes). The sort wrapper calls
  0x3da3970 at +186 too.
* Three 86-byte vector cleanups have the same object bytes. Their
  incoming calls and addresses distinguish them. Each calls 0x3da3970
  at +8. In the five-unit build, that destructor is at 0x28ea0.
  All five routes to it resolve to the same definition.

| Calling field | #115 cleanup | Five-unit linked VA | Six-unit linked VA |
|---|---|---|---|
| 0x388d4b0 +398 and +457 | 0x38f37b0 | 0x1ce80 | 0x1cf90 |
| 0x36e48d0 +266 | 0x36d80d0 | 0x25d30 | 0x24ec0 |
| 0x3dd51f0 +1188 | 0x3d8b9d0 | 0x280a0 | 0x24ec0 |

[The probe](promote.py) builds the existing digest model and vote roots
with [three storage drops and three function pointers](promotion.rs).
It uses a Rust rlib and a ThinLTO cdylib for static inspection. The
withdrawal key, vote types and codegen context remain inferences.
The two same-named local drop symbols are resolved by input object
and section in the LLD map. The checker follows object RELA and
verifies the resulting output addresses against linked instructions,
the symbol table and dynamic relative relocations. Only zero-filled
four-byte PLT32 or GOTPCREL fields with addend -4 are masked. Target
slots, import names, direct destinations, FDE bounds, CFI and LSDA
are checked. Negative controls include swapped cleanup destinations,
changed displacement bytes, omitted RELA, altered addends, missing
GOT entries, truncation, endpoint flips and exception data changes.

### Comparison and limits

Five units reproduce 16 full FDEs with 13 layouts, 4,417/4,801 raw
bytes and 4,393/4,393 outside 102 fields. The linked addresses of both
204-byte copies and all three 86-byte copies are distinct. Drift sort
at 0x3e18110 is 2,051 bytes against 2,147. Six units match that body
and its four calls through 0x64e9ad8 to 0x426e410, but collapse the
last two addresses in the table. The six-unit build fails the distinct
cleanup check. Its quicksort is 4,334 bytes against 2,295.

Across builds, 17 VAs cover 6,948 bytes, 14 object layouts, zero
raw-equal bodies, 6,520 raw-equal bytes and 6,496/6,496 equal outside
113 fields. This union counts each VA once and includes no credit for
unmatched callees. Both builds miss the append at 0x35600d0 reached
from +236 (2,517 vs 1,619), tree drop 0x393b100 (1,733 vs 1,797)
and walks 0x3911120 (958 vs 938) and 0x3909ff0 (850 vs 834).
[Full records](promotion.json) include all unequal extents in gaps,
source and linked text, object identities, target hashes, operands
and unwind records for compared bodies. No data or vtable equivalence,
external helper closure, whole-ELF placement, registry increment or
gate change is claimed.

Run from the repository root with the toolchain above and rustc's
bundled LLD. [Offline output](promotion.log) lists both commands per
configuration and the byte counts. Each configuration is built twice
under work/. Neither linked image is executed.

```sh
p=research/work-items/RE-010-i3917-bridge-collector-drops
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/promote.py" > work/promotion.log
cmp "$p/promotion.log" work/promotion.log
```

Next test whether the append at +236 can retain its 1,619-byte
boundary in the same link as the 1,225-byte collector at +45.

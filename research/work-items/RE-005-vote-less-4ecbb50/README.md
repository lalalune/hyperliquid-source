# RE-005 #3912 · Strict vote order at 0x4ecbb50 and 0x4fb0590

Action-wire, Linux x86-64 node #115, ELF VAs.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and locked compilation only. No executables under test run.

## Evidence

Two distinct .text FDEs have the same predicate implementation. One
Rust symbol supplies both comparisons. Each instance is counted once.

| Start | Exclusive end | Example inbound call | 113-entry switch | Equal before placement | Equal after |
| --- | --- | --- | --- | ---: | ---: |
| 0x4ecbb50 | 0x4ecc86e | 0x4e683d8 | 0x918130 | 3221 | 3358 |
| 0x4fb0590 | 0x4fb12ae | 0x4f791e9 | 0x9192cc | 3226 | 3358 |

The shared epilogue compares AL with 0xff and sets AL on equality
(+0x492). Calling the derived Ord implementation and testing its result
against Ordering::Less reproduces this operation. [less.patch](less.patch)
changes which comparison the MIT ordering probe retains, allowing the
derived method to inline. This supports a strict vote order predicate.
The historical source, caller type and generic context remain inferred.

## Implementation and comparison

[census.py](census.py) compares clean builds including direct child
records, then places the main symbol with both destination ranges
overwritten by 00 and again ff. It uses the ELF readers and frame checks
from the adjacent vote packets. [census.json](census.json) retains the
unplaced Rust bytes, all fields, candidates, destinations and frame
records. [bodies.bin](bodies.bin) contains the two distinct placements.
Each 4-byte relocation starts at zero with addend -4. Write destination
minus next PC. No remaining mask. CIE and CFI programs agree, excluding
frame addresses and pointers. Neither FDE has an LSDA.

* The full switch vector selects a unique .rodata base per instance.
  All 12 memcmp sites use the dynamic import at 0x64dfb50.
* The 12 L1Map references are shared with the independently checked
  0x542ad20 ordering dispatcher. Match its compiler symbols by generic
  type before the instantiating crate suffix, and recheck the full
  map FDEs with the [other build](../RE-005-global-vote-4d3bbe0/).
  This predicate build inlines iterator comparisons inside those
  wrappers. For example the +0xb6 callee measures 917 versus 439 bytes.
  No claim of same-build map closure.
* Two user-slice calls resolve through the call and tail branch at
  0x57d5c97 and 0x57d5cbf. Select the nearest lane FDE matching each
  remaining compiled helper outside its relocations. The ordering
  deployment helper here has 2,125 bytes at 0x4ed3fb0 and 0x4fb6730.
  The tree comparator has 265 bytes at 0x4ef6a20 and 0x4fb7650.
  Distance is a layout inference, not an independent linker model.

[offline.log](offline.log) includes endpoint and relocation mutations,
+/-1 extent controls and 25 alternate placements per function. Both
3,358-byte instances agree, zero normalized-only or unmatched in this
pair. Helpers and peers receive no additional credit. Recursive helper
placement, other data, vtables, full unwind layout and component identity
remain open. No gate change. The [control](control.log) also
checks 0x4d3dcd0 in the earlier global vote chain. This build's 265-byte
tree body matches there outside three calls to 0x513b420. Replacing the
predicate with `a.cmp(b).is_lt()` changes the epilogue to a shift and
produces 3,356 bytes, rejected for both extents. Next resolve the
1,001-byte tree equality helper reached by VoteGlobalAction::eq.

## Reproduce

Linux x86-64, Rust 1.95.0, GNU binutils 2.42, Python 3.12. From repository
root with commit 57a0c0064164676723a35b5166805a771190a822 available:

```sh
d=research/work-items/RE-005-vote-less-4ecbb50
bash "$d/build.sh" work/l6g
bash "$d/build.sh" work/l6h
bash "$d/control.sh" work/strict-control
python3 -B "$d/census.py" --builds work/l6g work/l6h
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x4e68360 --stop-address=0x4fb12ae artifacts/node/115/hl-node | grep -E '4e683d8:|4f791e9:|4ecbfe2:|4fb0a22:'
```

Append `--write --register` to the two-build command to regenerate via
register_census_delta with the action-wire shard and byte_windows_io
for the evidence pins, then run `make catalogue`.

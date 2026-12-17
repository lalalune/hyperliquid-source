# RE-015 #3909 Positional uaR, msc and the five trailing bytes

Global configuration (constants), Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 0ed4729347550a715a472864105b462df4b9d5fc.

## Reproduce

From the repository root at this revision on Linux x86-64 with Python
3.12, Capstone 5, binutils 2.42 and Rust 1.95.0

```sh
q=research/work-items/RE-015-chain-codec-115/locus-sequence-slots
bash "$q/../locus-map-defaults/check.sh" >work/slots-base.log
bash "$q/../locus-sequence-pdl/build.sh" >work/slots-pdl.log
cmp work/seq.hex "$q/../locus-sequence-pdl/seq.hex"
bash "$q/build.sh" >work/slotlog
cmp work/seq.hex "$q/seq.hex"
cmp work/seq.json "$q/seq.json"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Evidence

offline.log records raw instructions at ELF VAs, build hashes and
relocations. seq.json contains four complete FDE ranges (exclusive ends),
SHA-256 values, decoded offsets into seq.hex and eight resolved bindings.
Each more binding comes from the earlier chain check. Each value binding
comes from the corresponding map reader in locus-map-defaults.

| Visitor | uaR call | blp call | msc call | Result scratch base |
| --- | --- | --- | --- | --- |
| 0x1f7e100 | 0x1f810db | 0x1f81740 | 0x1f81b97 | rsp+0x1760 |
| 0x4112920 | 0x41158db | 0x4115f50 | 0x41163a7 | rsp+0x1610 |

Both adapters reserve 0x8000000000000001 for absence and increment it
for errors. A close before uaR selects default words (0,8,0,0) and the
next blp access sees the same unconsumed close. Its tag 2 leads to
invalid length 8. The Rust continuation folds those steps on this
error path. The earlier locus-sequence-chain packet checks the close
and length formatting contracts.

The last access can default successfully. The absent arm skips writes
back to rsp+0x338 and +0x33c. The replay checks intervening stores and
four calls via the presumed copy slot 0x64df508 with destinations above
that region. The loads at 0x1f81f2a and 0x411673a and their following
byte loads retain the low five bytes of the tag at record +0xa73..+0xa77.
This inference assumes ordinary copy semantics. These are storage bytes
with no inferred field meaning. The map uses separate scratch and its
unresolved tail remains untouched.

## Implementation and comparison

Independent MIT Rust read_sequence_slots in src/node115-chain-name-codec
continues from element five through chain, pdl, optional accesses and
the closing delimiter. It accepts sibling readers as callbacks. Earlier
Rust stopped before uaR. The probe uses synthetic single-token readers,
seven synthetic siblings and 32 opaque output patterns. The comparison
checks 98 projected bytes and remaining canaries across two sites,
four names, both flags and both final presence states. 1,024/1,024
matched. Ten mutations including all five tail bytes failed.

body.rs and msc.rs instantiate the same sequence_element using
Option<Vec<u64>> with opaque trailing words to model the observed
niches and extents. This is a layout hypothesis only. No foreign code
runs. Two optimized object builds agree per type. GNU ld places the
Rust sections via locus-sequence-pdl/place.py. All four bodies match
raw (468/468 bytes, no masks). Each shifted call and entry mutation
failed. 37 tests, formatting, Clippy and earlier replays passed.

## Results and limitations

Proposed registrations only. No gate or captured execution. Sibling
reader internals, ownership, cleanup, full caller equivalence and copy
implementation remain open. Next compare the two blp adapters including
the indirect copy binding and required length guard.

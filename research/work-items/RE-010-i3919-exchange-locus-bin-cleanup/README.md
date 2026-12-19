# RE-010 #3919 | Locus byte visitor with Clearinghouses cleanup

Exchange, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One new first-party comparison. Static inspection and compilation only.

## Observations

ELF VAs, ends exclusive. The Locus reader 0x1ac8460..0x1ace15a calls
0x183c570..0x183c857 at 0x1ac9dda. Compare the other instance at
[0x4814850](../RE-010-i3919-exchange-bin-visitors/README.md). Both
use the 16-element Locus expectation and the same first field.
This instance retains the branches for missing elements 0, 1 and 2
and the cleanup of an intermediate vector. The length descriptor
0x641ef40 points to 0x5ca593. The Expected table at 0x641ce90 names
0x5c4f180. The first two element calls pass a byte and a return slot
at stack offset 0xa8. The third conversion is inline.

| Call or data site | Target | Observed operation |
| --- | --- | --- |
| 0x183c5ca | 0x276aa70 | Context, caller tests low dword for 2 |
| 0x183c654 | 0x274c940 | Clearinghouses, caller tests byte for 9 |
| 0x183c6cc | 0x642c518 | SpotClearinghouse Expected vtable |
| 0x183c7bb and 0x183c828 | 0x230f810 | Drop elements at stride 0x510 |
| 0x183c809 | 0x18a5920 | Drop the intermediate vector while unwinding |

The tables 0x64395f8, 0x643a558 and 0x642c518 name methods 0x2773990,
0x2773c70 and 0x22f5ba0. The compiled methods reproduce the three
25-byte bodies after placing their text pointers to 0x7c8112,
0x7d175b and 0x7ba9df. The compiled Context helper returns tag 2
after formatting the unexpected byte, as does the target. Therefore
a nonempty slice with a usable count fails on the first byte regardless
of its value or suffix. The later branches are present in the code.
They do not imply that a byte slice can construct Clearinghouses.
Null or empty input takes invalid_length(0). A saturated input count
with a byte available takes the checked overflow branch.

## Build and evidence

The field order and extents follow the MIT RE-008-fam-a-order-decoders
Locus probe. long.rs derives the outer visitor. Two outlined visitors
use serde's default integer rejection. The 128-byte Context and
0x5f0-byte SpotClearinghouse use Option fields to model result layout.
ClsItem contains eight separate vectors to produce an outlined drop
at the observed item size. The allocator adapter comes from the MIT
RE-010-i3919-exchange-begin-block-drops-wave4 probe. Its jemalloc
symbols stay unresolved. The Error adapter and rustc flags are from
the MIT RE-008-staking-cstaking-bin-48099b0 probe. The field stand-ins
support this rejection path only. No successful decode is claimed.

| FDE start | Bytes | Raw | Relocations | LSDA bytes |
| --- | ---: | ---: | ---: | ---: |
| 0x183c570 | 743 | 641 | 27 | 53 |
| 0x276aa70 | 125 | 106 | 5 | 0 |
| 0x274c940 | 114 | 95 | 5 | 0 |
| 0x18a5920 | 194 | 172 | 6 | 25 |

Only the first row enters the registry. The others already have
windows. All four source functions reside in one object. compare.py
checks each internal edge against its exact section and symbol offset,
compares unlinked bytes with four-byte PC32, PLT32 and GOTPCREL
masks (addend -4), then compares every byte after placement to the
observed referents. All 635 unmasked parent bytes match. Exactly one
of 43 equal-size FDEs matches. Unwind comparison uses the repository
normalization of CIE personality references, CFA and LSDA, including
the eight parent call-site ranges. The full records are in census.json.
All 43 destination shifts and 1,176 single-byte corruptions fail.
The verifier also rejects shifted and changed bounds. Replacing the
Option with two plain words keeps 743 bytes but moves 16 stack
displacements by eight. Using a Vec at the same record size gives 767.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0, Python 3.12,
pyelftools and Capstone. build.py uses the locked offline dependencies
of RE-007-i3916-margin-table-u8-reject. No probe is loaded.

```sh
p=research/work-items/RE-010-i3919-exchange-locus-bin-cleanup
d=$(mktemp -d work/locus-cleanup.XXXXXX)
for n in a b; do python3 -B "$p/build.py" "$d/$n"; done
python3 -B "$p/compare.py" "$d/a" "$d/b" > "$d/replay"
cmp "$p/offline.log" "$d/replay"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x183c570 --stop-address=0x183c857 artifacts/node/115/hl-node
```

Creation used --write then --register via RE-008-alt-state-decoders,
then make catalogue. bodies.bin is the unplaced parent STT_FUNC.

## Gaps

The element drop is 221 vs 1,097 bytes, invalid_length is 101 vs 93,
and custom is 157 vs 154. The source path at the overflow location
differs, with equal value.rs suffix, line 1096 and column 17. GOT
destinations and the unwind-resume PLT call are placement bindings.
The length formatter, allocator, panic helpers, caller and overall
link remain outside this comparison. No identity gate is changed.

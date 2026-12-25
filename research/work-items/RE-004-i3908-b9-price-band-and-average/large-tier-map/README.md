# RE-004 #3908 · Large tier-map construction in the assets consumer build

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 90b70f73050140740ae78e2f823fa097fc50a066. ELF VAs, exclusive ends.

## Reproduce

From repository root on Linux x86-64 with GNU readelf, run

```sh
q=research/work-items/RE-004-i3908-b9-price-band-and-average/large-tier-map
bash "$q/build.sh" >work/i3908/large.log
cmp work/i3908/large.log "$q/result.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

Use the sibling tier-consumer locked offline Cargo harness and its existing
MIT risk storage module, two release directories, 256 l1 codegen units,
ThinLTO, overflow checks and save-temps. Only synthetic Rust tests run.
The log records tool versions, full object and target text, RELA bindings
and decoded instructions. The prior five comparisons and three tests
remain enforced by run.sh in the scratch directory.

## Evidence

The earlier RE-007-risk-builtin-tier-callees/comparison.log records 688
and 393 bytes against 394 at 0x387b360. RE-001-node115-l1-margin-closure
also reports the direct sort call discrepancy. The shared consumer build
emits the six-byte indirect form at +0x152. Its GOTPCREL operand names
a different driftsort specialization from the earlier conversion sort.
The #115 slots 0x64e93b0 and 0x64e9120 resolve to 0x36fb630 and
0x36eac80 respectively. The first symbol's actual definition is compared
below. This demonstrates one compilation context, without identifying
the original build flags.

The initializer calls conversion at 0x38dfd1a. After deduplication,
0x3cc5c0e compares the row count with 64 and JBE skips construction.
The larger branch computes the end using 40 bytes per row and calls
0x387b360 at 0x3cc5c39. The constructor uses unsigned JAE at 0x387b479
for counts at least 21. Thus a large input on this path reaches the
indirect sort, though the one-row built-in loop cannot exercise it.

## Implementation and comparison

| Function VA | Raw equal | Placed equal | RELA |
|---|---:|---:|---:|
| 0x3cc5bd0 | 269/294 | 294/294 | 7 |
| 0x387b360 | 360/394 | 394/394 | 9 |
| 0x36fb630 | 232/263 | 263/263 | 8 |

Both builds agree. Zero raw matches, three complete placed matches,
861/951 raw bytes. No masks. Each call has one four-byte PLT32 or
GOTPCREL operand, addend -4. Use target call destinations or GOT
addresses as layout inputs, check symbol roles and dynamic addends,
then apply S+A-P. Reject all 24 one-byte address shifts and 951
individual byte flips. These are conditional placements.

## Results and limitations

Controller candidates for dependency review are the constructor and
sort wrapper. Deduplicate against existing risk and library comparisons.
No registry edit, new asset denominator or gate requested. The initializer
still measures 1367 vs 1450 in this build. The deeper sort, bulk push,
allocator, unwind metadata and other helper implementations remain outside
these comparisons. Next verify duplicate rows around the representation
boundary and follow the other compiled sort symbol.

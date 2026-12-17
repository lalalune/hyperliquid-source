# RE-001 · Unlinked BTreeMap child schedules on node #115

Linux x86-64 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [paired-object comparison](../paired-objects/README.md) found 18
non-relocation differences in each of eleven BTreeMap children reached
by sixteen drop wrappers. The [instruction order study](../child-order/README.md)
by 0xQueenQ (#11320, 78d03a5d28) identified a two-codegen-unit compiler
schedule. This replay separates that compiler result from address prediction.
It keeps both raw builds and the exact prior mismatch offsets. Neither
build receives a node-derived displacement. No registry entries or progress
credit come from this packet.

| ThinLTO codegen units | Raw equal / 9,295 | Equal outside fields / 9,031 | Raw-equal functions / 11 |
| --- | ---: | ---: | ---: |
| 1 | 8,834 | 8,833 | 0 |
| 2 | 9,032 | 9,031 | 0 |

The changed instruction pairs begin at decimal offsets 67, 270 and 500
(484 in the third pair at 0x2473980). The first and third pairs exchange
two MOVs. The middle pair exchanges two zeroing XORs. The decoder checks
both complete instruction streams. The eleven one-unit compiler bodies,
relocations and negative comparisons must reproduce the earlier paired
records. The changes account for all 198 differences outside the 66
relocation fields. Each two-unit body retains 24 zero field bytes.
At 0x2470760 one of these bytes happens to match the release.

The two source bundles concatenate full compiler symbols in increasing
target address order. [records.json](records.json) stores each offset,
body digest, relocation table and both raw and non-relocation differences.
Each changed opcode control must lose the non-relocation match. Changing
one byte in each relocation field preserves that match and must change
the body digest. The verifier also pins the complete bundle hashes.
Neither the original Rust layouts, original compiler settings, specific
LLVM scheduling pass nor any complete link has been established.

## Offline reproduction

Use rustc 1.95.0, the Linux x86-64 standard library, Python and Capstone
5.0.7. Each replay builds two new object sets from the same pinned
[probe](../paired-objects/probe.rs). It executes no probe or node code.

```sh
make fde-index
p=research/work-items/RE-001-node115-upper-l1map-drop-variants/tail-bindings/child-schedules
python3 -B "$p/verify.py" >work/child-schedules.log
cmp "$p/offline.log" work/child-schedules.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The optional `--emit` rewrites only the three local compiler comparison
files, after checking both compiler bundle hashes. See [offline.log](offline.log)
for all starts, offsets, counts and bundle digests.

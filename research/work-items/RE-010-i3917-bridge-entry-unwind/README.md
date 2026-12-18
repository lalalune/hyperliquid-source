# RE-010 #3917 · Exception paths in Bridge2 tracker entries

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison of bridge dependencies in foundation, rust-alloc and
rust-core. Baseline 3e53cc79c5 plus the adjacent
[deposit entry packet](../RE-010-i3917-bridge-deposit-entries/).
Can the Rust builds matching 39 text bodies also reproduce their
unwind records, including the cleanup edges on each map transition?

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3,
Capstone 5.0.7, pyelftools 0.33 and rustc 1.95.0 (59807616e) run

```sh
p=research/work-items/RE-010-i3917-bridge-entry-unwind
python3 -B "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3cc6eb0 --stop-address=0x3cc73ca artifacts/node/115/hl-node
```

The verifier uses the entry packet's locked, offline ThinLTO builds,
including its inline-threshold, codegen-unit, iterator and cross-crate
variants. It observes each linked ELF during the original comparison.
Both fresh runs must reproduce all 20,123 compiler bytes, the complete
text records including 292 relocation fields, and the metadata here.
Only authored tests execute. [offline.log](offline.log) preserves the
comparison results. `--write` regenerates [records.json](records.json).

## Observations

Addresses are ELF VAs. Ranges are half open. The entry packet traces
0x368dc87 and 0x368dd11 in the deposit tracker and 0x368b40d in the
withdrawal tracker. The three entry functions each have an 84-byte FDE.

| Entry | FDE VA | Exception table VA | Table bytes | Ranges with a pad / total |
| --- | --- | --- | ---: | ---: |
| 0x3cc6eb0..0x3cc73ca | 0x124d07c | 0x2ff148 | 64 | 5/9 |
| 0x3cc9260..0x3cc96c8 | 0x124d370 | 0x2ff310 | 40 | 3/6 |
| 0x3cceac0..0x3ccef28 | 0x124da98 | 0x2ff698 | 40 | 3/6 |

The outer entry protects two calls to 0x393d320 with different pads.
The range at 0x3cc6fc7 lands at 0x3cc73af and the one at 0x3cc7150
lands at 0x3cc7388. Two adjacent calls to 0x4531f20 at 0x3cc717b
and 0x3cc7186 land at 0x3cc7350 and 0x3cc734b.
The further call in 0x3cc7353..0x3cc735e uses action 1 and pad
0x3cc7382. The two inner tables agree exactly. Their three nonzero
pads cover calls to 0x393a200, 0x458c6e0, 0x393a200 in the first
and 0x393cba0, 0x458cd30, 0x393cba0 in the second. Equal cleanup
layout alone cannot identify the called destructor.

Across all 39 physical FDEs (2,940 bytes), four reference the 24-byte
zR CIE at 0xca6ed8 and 35 reference the 32-byte zPLR CIE at 0x103d604.
There are 35 distinct language-specific data areas (LSDAs), 1,148
bytes including alignment. The 148 call-site records include 85 with
nonzero landing offsets and 29 with action 1. Each recorded tuple is
[start offset, length, landing offset, action] relative to its function.
The 85 ranges with pads protect 93 calls. In both images the verifier
finds the call instructions within each range, checks that the last
call ends at its upper bound and resolves each four-byte operand
against the text comparison's retained relocation. The edges in
records.json give the call VA, the direct target (79 calls) or GOT
slot (14 calls), landing VA and action. This excludes data references
such as the location at 0x646ebc0 in each of four tree iterators.
Twenty tables use an action record with filter -1, no following action
and an empty filter list. Fifteen omit the type table.

## Comparison and controls

The target and probe frames agree after independently resolving the
four-byte CIE distance and PC at FDE offsets 4 and 8, plus the LSDA
pointer at 17 where present. The only variable CIE field is the
four-byte relative pointer at offset 19 of zPLR. Its target slot
0x64efa28 resolves to FDE start 0x5cad7b0. Each probe slot resolves
to rust_eh_personality. No instruction or exception table byte is
changed. Each linked reference is checked before removing the
address-dependent bytes from comparison.

The decoder checks the ULEB128 call-site length, ordered ranges,
instruction boundaries, pad offsets, action and filter bytes and
four-byte alignment. All 35 target lengths reach the next indexed
LSDA exactly. Using that distance as the probe size would overrun six
tables. For example the probe for 0x38f5ef0 has 60 bytes to the next
indexed start and a 20-byte table. The other five are 0x3dc7f10,
0x458cd30, 0x3895fa0, 0x3da55b0 and 0x3889740. Both spans are retained.
Only the decoded aligned table is compared.

Every one-byte table truncation is rejected on both sides. Flipping
one bit at each probe byte rejects 2,940 FDE, 1,216 CIE and 1,148 LSDA
mutations. These are checks per reference. The two shared target CIEs
occupy only 56 bytes. No additional text, twin or metadata credit,
and no gate change.

## Inference and limits

The paired pads support distinct ownership states during conversion
and a separate failure path during cleanup. No exception was thrown
through the captured ELF. These results leave the personality body,
transitive calls, data, vtables and integrated layout open. Next reconcile
the entry build's tree destructor sizes with the existing sysroot
comparisons for 0x393a200 and 0x393cba0 in one linked build.

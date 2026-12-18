# RE-010 #3925 | VaultRelationship Parent over MessagePack

Vaults, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference cc6aca87d3 plus the lane's RE-010-i3925-vaults-visitors comparator.
The question is whether the 4972-byte Parent reader can be placed across all
three regions with its jump tables and exception metadata. These are existing
fp-vaults comparisons from RE-008-alt-oracle-hip3-template. The independent
Rust input is the tagged VaultRelationship derive with childAddresses in
harness/l/src/trackers.rs lines 238–247. No new physical coverage or gate.

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.12, Capstone 5.0.7 and pyelftools 0.33.
Use the repository root, separate target directories and one checkout path.
The original locked release profile uses ThinLTO, opt-level 3 and overflow
checks. No captured binary or harness execution.

```sh
set -e
base=research/work-items/RE-008-alt-oracle-hip3-template
d=research/work-items/RE-010-i3925-vaults-parent-rmp
for p in "$base" "$d"; do (cd "$p" && sha256sum -c MANIFEST.sha256); done
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
for i in 1 2; do
    export CARGO_TARGET_DIR=$PWD/work/v11/b$i
    (cd "$base/harness" && cargo +1.95.0 build -j 4 --release --offline --locked)
done
python3 "$d/check.py" work/v11/b1 work/v11/b2
```

The saved run reused both visitors builds. The local image hash in offline.log
can depend on checkout path. The replay requires equal builds, FDEs and
STT_FUNC sizes, object bytes and census relocation metadata. Initial output
used --write. For registry replay use --register followed by make catalogue.
records.json uses the ordinal of each symbol's first relocation as its key.

## Observations

| Complete ELF VA range, end excluded | Enclosing reader | Before | After | Jump table base |
| --- | --- | ---: | ---: | --- |
| 0x1ba0b10..0x1ba1e7c | 0x1994cc0 | 4714 | 4972 | 0x594914 |
| 0x3229af0..0x322ae5c | 0x31bebb0 | 4704 | 4972 | 0x6f0dac |
| 0x4afeab0..0x4affe1c | 0x4add620 | 4715 | 4972 | 0x8b5144 |

One local template matches precisely three .text FDEs outside the four-byte
PC32, PLT32 and GOTPCREL fields. Before placement 14133 of 14916 bytes
agree including incidental zeros. The prediction input has all three bodies
zeroed. S + A - P over 68 slots and 30 symbols per copy gives 14916 equal
bytes with zero masks. Each placed body has one equal-length raw hit.
The four table bases relative to the same section are 0, 900, 972 and
1872. Reconstructing all 486 signed words from object RELA labels selects
one table per copy. CIE and FDE bytes agree after moving the CIE reference,
start, LSDA and indirect personality reference. The map caller's CIE
points to 0x64efa28 with RELATIVE to raw-equal 0x5cad7b0. Each LSDA has
a 106-byte call-site table, two-byte action and four trailing zeros through
the filter terminator. The initial five-byte suffix check failed at +111.
The full six-byte suffix gives 117 equal bytes per copy.

## Selection, controls and gaps

Each 2137-byte enclosing reader calls a paired visit_map and visit_seq,
both of which call the same Parent reader. The envelope and the 1553-byte
ignored-value reader constrain error paths and decode.rs locations.
Of 282 masked 715-byte helpers only 0x34154c0 calls a 125-byte helper
naming Parent through its vtable. The corresponding GOT slot 0x64e45d8
precedes the field reader slot by eight. The latter resolves to a masked
626-byte helper at 0x34052e0 using the same field table as the middle
region's 105-byte visitors. GOT adjacency, region order and nearest
childAddresses string to the short-buffer message are layout hypotheses.

After erasure, scanning .text for E8 displacements leaves three candidates
each for map, sequence and extension field visitors from 1495, 1374 and
1659 masked hits respectively. Each regional triple uses one field table.
The same exclusion and the tree drop select the 3109, 3109 and 2818 byte
tree readers. The scan includes unaligned hits and does not cover indirect
calls. The third reader differs in length and the middle 56 and 203 byte
drops differ under masks. They have call-edge support only.

Two 116-byte specializations per region have the same template and outgoing
edges. This leaves a permutation even after the E8 exclusion. We tested
the ordering seen in the 2236-byte readers at 0x1bae290, 0x3244cc0 and
0x49f9c10 against the opposite ordering in the 2066-byte family. Both
hypotheses were developed after target inspection. Only the former gives
raw equality. The latter differs at 4, 3 and 5 bytes respectively, all
within fields +2212 and +4138. This checks a layout choice and cannot
independently identify the original linker symbols. The comparator also
rejects wrong-region placement, a short read, shifted start, bit flip,
every perturbed destination and each perturbed jump label.

Only these three disjoint bodies enter the comparison. Callers, helpers,
tables and exception bytes do not increase the count. Whole-component
ownership, indirect edges and ELF identity remain open. Next isolate the
2818-byte tree reader's codegen difference at 0x493f7c0.

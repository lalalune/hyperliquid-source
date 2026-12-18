# RE-001 #3914 · Removing the selected global vote round at 0x2dccdf0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 69bba5c980c39f1b8cb69745868f384e9625db24. Which removal policy
matches the outer map of the L1 vote tracker? This packet follows the
[stored vote search](../RE-001-agent-vote-57d5580/) back to its caller.
The new window belongs to **foundation**, following L1Map::remove at
0x2dc9ff0 and 0x2dcd5a0 in fp-foundation. The l1-shared caller, its
second instance and all dependencies receive zero new bytes here.

## Evidence

All addresses are ELF virtual addresses. At 0x28abf15 inside the FDE
[0x28abef0,0x28ac489), the call reaches [0x2dccdf0,0x2dcd035).
RSI points 24 bytes into the tracker. RDX takes a stack address, but
the removal does not read key bytes. The caller checks 0x87 on return,
copies 0x110 bytes on a hit, then tests 0x86. The inner map at +0xf0
has a 0x130-byte stride. See the [exchange caller observations](../RE-010-node115-exchange-global-vote/)
for the upstream selection and two source locations.

The tree test negates the word at RSI and branches on overflow state.
A null root or an empty leaf returns absence. An empty internal node
descends edge zero at +0xbc0. A nonempty node selects slot zero and
calls 0x26e0340. This path reaches the result copy without testing a
post-removal length against 32 or converting the tree into a ring.
The other branch reads the deque length at +24, handles the wrapped
layout and calls 0x24e4230 to shift rows. Three more displacements
reference the memcpy import. The comparison checks all five four-byte
operands, including the complete field when some raw bytes coincide.

## Implementation and comparison

The independent MIT probe models a unit key, an optional 240-byte vote
and 32-byte map. Two sets model the 64-byte support row. Only the
layout is inferred for the unread validator portion. The vote and map
are repository reconstructions. The entry policy already selects a
zero limit at 272 bytes. The existing direct removal instead always
demotes below 32. It builds to 958 bytes. Applying the entry policy to
removal in a temporary copy yields 581 bytes. This tests the 272-byte
case only. No change to node115-base or claim about other widths.

| Target start | Linked start | Raw equal | Equal outside fields | Fields |
|---|---|---:|---:|---:|
| 0x2dccdf0 | 0x46990 | 562/581 | 561/561 | 5 |
| 0x26e0340 | 0x489d0 | 195/240 | 192/192 | 12 |
| 0x24e4230 | 0x45d40 | 621/657 | 621/621 | 9 |
| 0x1d5dbc0 | 0x3e450 | 690/706 | 686/686 | 5 |
| 0x1d5b770 | 0x3d9c0 | 2563/2694 | 2558/2558 | 34 |
| 0x1cc07c0 | 0x3d3f0 | 618/683 | 615/615 | 17 |
| 0x1cc2690 | 0x3d6a0 | 722/786 | 722/722 | 16 |

Seven field-qualified bodies, zero raw-equal, two unmatched out of nine.
Only the first row is registered. The six alloc helpers include the
occupied entry, wrap copy, internal and leaf removal and both bulk
steals. The checker aligns decoded references with .rela.text, resolves
PC32, PLT32 and GOTPCREL destinations, compares ten literals and twelve
Rust locations, and checks GOT slots and imports. It compares the CIE
and FDE programs with pointers resolved separately, including the 32-
and 44-byte exception tables and personality. All seven FDE record
lengths agree. census.json retains compiled bytes, hashes, frames,
symbols and every operand. offline.log lists both destinations.

## Reproduce

From the repository root on Linux x86-64 with the cached locked crates,
rustc 1.95.0 (59807616e), Python 3.12, Capstone 5.0.7, pyelftools 0.33
and binutils 2.42 run the following. The two prior builds supply the
vote rlibs and locked profiling allocator. No captured or probe ELF runs.

```sh
D=research/work-items/RE-001-round-2dccdf0
(cd "$D" && sha256sum -c MANIFEST.sha256)
votes=$(bash research/work-items/RE-001-agent-vote-57d5580/build.sh)
alloc=$(bash research/work-items/RE-001-agent-expiry-3be8660/build.sh)
tmp=$(bash "$D/build.sh" "$votes" "$alloc")
python3 -B "$D/census.py" "$tmp" >"$tmp/replay"
cmp "$tmp/replay" "$D/offline.log"
objdump -d -Mintel --start-address=0x28abef0 --stop-address=0x28ac489 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2dccdf0 --stop-address=0x2dcd035 artifacts/node/115/hl-node
readelf -Wr "$tmp/first/wide"
```

Both links use eight codegen units, opt-level 3, checked overflow,
ThinLTO and --emit-relocs. The replay requires identical linked text
hashes and records. It rejects 6,473 mutations covering each source
byte, each target field and shorter and longer inputs on either side.
Omission of each individual field also fails. Regenerate with --write,
then run `python3 -B "$D/register.py"` and `make catalogue`.

## Limits

The cleanup destinations 0x26ac7b0 and 0x1c56b50 cover 276 bytes each.
The corresponding linked tuple and round drops span 954 and 908 bytes.
The larger drops inline vote destruction. They remain open, as do the
transitive allocator and panic code, global data placement, any vtables
outside this path and whole-component identity. No gate change.
Next compare 0x4dde7e0, the distinct 433-byte removal called from
0x5375fa0, with BTreeMap::remove kept out of line.

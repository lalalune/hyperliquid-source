# RE-001 #3914 · Stored vote order at 0x57d5580

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [mapped inventory](../RE-010-node115-l1-shared-mapped-inventory/)
assigns this vote closure to l1-shared. It supplies the comparison used
by [the retained key search](../RE-001-node115-slice20-equal/tag95-queue/).
Only the first row below is submitted, a relocation-qualified FDE.
There are no raw-equal or unmatched bodies in the one-body selection.

| VA, end exclusive | Linked VA | Equal raw | Equal outside fields | Fields |
|---|---|---:|---:|---:|
| [0x57d5580,0x57d63f0) | 0x280a0 | 3565/3696 | 3536/3536 | 40 |
| [0x57fa7e0,0x57fa991) | 0x27ee0 | 413/433 | 413/413 | 5 |
| [0x24a8b30,0x24a99a0) | 0x280a0 | 3564/3696 | 3536/3536 | 40 |
| [0x24c7fa0,0x24c8151) | 0x27ee0 | 413/433 | 413/413 | 5 |

## Observations

The two calls with displacement offsets +0x141 and +0x39e in
[0x5375fa0,0x5376539) select 0x57fa7e0. The corresponding calls in
[0x28abef0,0x28ac489) select 0x24c7fa0. Each search calls its own
comparator at +0x43, +0xca, +0xee, +0x15b and +0x180. Every location
above is an ELF VA or an offset from a complete FDE start.

The comparator loads the first word through RSI before RDI. It subtracts
20 and substitutes 77 on unsigned underflow. Different ranks exit via
the signed comparison. Ties through 112 dispatch through a PC-relative
table. The node tables at 0x935244 and 0x5ee50c and the linked table at
0xe4e4 have the same 113 function-relative arms at 55 distinct offsets.
The checker resolves the 113 PC32 addends individually and verifies
instruction boundaries. The table bytes are excluded from text credit.

## Interpretation and limits

The [vote-ordering probe](../RE-001-node115-alt-vote-ordering/) supplies
the MIT action types and derived ordering at base c1a84046ff. The build
exposes the action module to a second crate. A binary search over borrowed
rows compares the stored vote to the query. The key is 240 bytes in a
304-byte row. The trailing 64 bytes stand in for unread values. The probe
does not define vote thresholds or reconstruct the complete tracker.

The 40 comparator operands are one PC32 table reference, 12 GOTPCREL
memcmp references resolved through the import tables and 27 PLT32
branches. The 27 branches reach 26 distinct targets on each side of
the node. Two calls reach the same slice comparison. The calls at
+0x247 and +0x8a1 reach different map comparisons in the node, but share
0x2fe90 in the probe. All 26 corresponding helper extents agree outside
their own relocation fields. This is a diagnostic only. Their transitive
operands and unwind records remain open. The paired search belongs to
alloc. Neither it, the second copies, nor the helper comparisons receive
additional credit.

An exploratory round reconstruction produced a 1,432-byte ThinLTO body
with 19 calls versus 1,433 bytes and 17 calls in each node caller.
The different cleanup paths and key argument prevent qualification.
No caller, total ownership, data placement or identity gate claim.

## Reproduction and controls

From the repository root on x86-64 Linux with rustc 1.95.0, Python 3.12,
Capstone 5.0.7, pyelftools 0.33 and binutils 2.42 run

```sh
D=research/work-items/RE-001-agent-vote-57d5580
(cd "$D" && sha256sum -c MANIFEST.sha256)
tmp=$(bash "$D/build.sh")
python3 -B "$D/census.py" "$tmp" >"$tmp/result"
cmp "$D/offline.log" "$tmp/result"
objdump -d -Mintel --start-address=0x5375fa0 --stop-address=0x5376539 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x28abef0 --stop-address=0x28ac489 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x57d5580 --stop-address=0x57d63f0 artifacts/node/115/hl-node
objdump -dr -Mintel --start-address=0x27ee0 --stop-address=0x28f10 "$tmp/first/search"
readelf -Wr "$tmp/first/search"
```

No executable under analysis runs. Both builds must agree on linked
text hash, comparison records and unmodified closure bytes. The checker
retains raw CIE and FDE records, compares CIE bytes and the FDE extent
and program after the length, CIE pointer and initial address, and
requires absent LSDA. Only the four-byte displacements listed in
offline.log can differ inside the bodies. Each pair rejects 3,740
comparator and 442 search changes, covering every source byte, each
target destination and both ends of the length range. Each field
omission loses qualification. Each switch rejects 113 mutated entries
plus one shorter and one longer input.

Use --write to regenerate census.json and bodies.bin. Registration uses
`python3 -B "$D/register.py"` followed by `make catalogue`.

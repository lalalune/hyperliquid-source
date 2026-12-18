# RE-001 #3914 · Pending tree traversal and balancing in one link

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component l1-shared. Base 8ee3cdc2c5. Static ELF VAs throughout.
Can the pending retain loop reach the correct lower bound, inclusive
deadline iterator, growth and both removal routes in one executable?

## Reproduce

Linux x86-64, Python 3.12, Capstone 5.0.7, pyelftools 0.33, binutils
2.42, rustc 1.95.0 (59807616e). From repository root, rebuild twice
offline using the [allocator configuration](../RE-001-agent-tree-inserts/).
The script builds the independent Rust probe with locked vendored crates,
release opt-level 3, checked overflow, ThinLTO, two library and sixteen
binary codegen units, and retains linker relocations. No node execution.

```sh
D=research/work-items/RE-001-pending-tree-35c0cf0
B=research/work-items/RE-001-agent-tree-inserts
(cd "$D" && sha256sum -c MANIFEST.sha256)
out=$(bash "$B/rehash.sh" --allocator)
python3 -B "$D/census.py" "$out" >"$out/replay"
cmp "$D/offline.log" "$out/replay"
```

The one new allocation uses the existing single-delta registrar. To
regenerate on the base after checking for competing registrations, run

```sh
python3 -B - <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, 'research/work-items/RE-001-pending-tree-3900d60')
import register
register.HERE = Path('research/work-items/RE-001-pending-tree-35c0cf0').resolve()
register.main()
PY
make catalogue
```

## Evidence

[The earlier lower-bound comparison](../RE-001-i3914-l1-shared-ownership-pending-lower-bound/)
left 90 unequal non-field bytes in the extractor. The [pending probe](../RE-001-node115-l1shared-low-pending-prune/)
matched the extractor with a 48-byte growth helper. The [removal route](../RE-001-i3914-l1-shared-ownership-pending-remove-route/)
checked both edges to the leaf. The new comparison joins those paths to
the 100-byte grow_one shared with the named-agent closure and checks the
leaf's five calls to merge and redistribution implementations. It replays
the prior allocator comparisons and checks the complete linked .text hash
before accepting any new evidence.

* The 1,040-byte loop at 0x3d96e50 calls lower_bound at displacement
  offsets 227 and 684, then ExtractIfInner::next at 303 and 751. The
  two pairs share code in both binaries. At 0x35c0cf0..0x35c0f14 the
  two table loads (+36 and +467) select 0x797c7c. Four signed deltas
  relative to that base select instruction boundaries +0x31, +0xfc,
  +0x1d7 and +0x1f1. The linked table has four actual PC32 records.
  The +153 call and +310 load resolve via 0x64dfb50 to memcmp.
* The 592-byte iterator 0x39139b0 reaches 0x43bc600 via 0x64e9588
  at +443. The linked address equals the grow_one in the prior
  comparison. At +529 it calls 0x35bcbf0, whose +292 and +526 fields
  both reach 0x35aad30. That function calls 0x3534340 at +401 and the
  same two redistribution helpers 0x3526e50 and 0x352a690 at +424/+466
  and +1839/+1865. Offsets are decimal starts of four-byte operands.
* [Records](census.json) give every target and linked FDE, symbol,
  PC32, PLT32 and GOTPCREL field, addend, literal, source coordinate,
  body digest and raw differing offset. The [linked functions](bodies.bin)
  retain every displacement. CIE bytes and FDE bytes starting at the
  extent agree for all seven. None has an LSDA. Each linked .rela.text
  field corresponds to exactly one decoded external operand. No other
  bytes are excluded. The controls reject each linked byte mutation,
  each target field redirect and four length changes per function,
  6,221 per build plus 32 single-byte table mutations across both ELFs.

## Results and limits

[Two builds](offline.log) give 5,833/6,119 raw and 5,823/5,823 outside
74 fields. Seven qualified bodies, zero raw-equal, zero unmatched in
this selection. Only lower_bound adds a window (548 bytes, 532 raw),
as rust-alloc. The other six retain their registrations. This supports
the interpretation of address-first traversal, inclusive extraction
and shared B-tree balancing for pending deadlines. It does not identify
private source types, prove the original build settings or equate the
imported libc, allocator or panic implementations. The outer tree drop
0x392ffe0 still differs at 14 non-field bytes. Next examine its two
reordered move pairs and the separate parent 0x3be8660. No gate change.

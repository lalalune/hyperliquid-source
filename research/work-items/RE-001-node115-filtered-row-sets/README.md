# RE-001 #3929 · Filtered row collectors at 0x22baf90 and 0x22bce50

Foundation allocation, rust-alloc dependency. Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline ea08a19031 and the [round probe](../RE-001-round-22bc500/).
Do the 24-byte and 248-byte row collectors match with a zero lower
bound on iterator length?

## Evidence

The empty S3 row and decoded FDE cover [0x22baf90,0x22bb2ed) in ELF VAs.
0x2ae6d70 and 0x2cb2570 both call it at +0x5eb. The first caller scales
ring indices by 24 and passes a descriptor at rsp+80 to the collector
at 0x2ae735b. The collector copies 72 bytes. Tag 2 selects the two ring
spans. At 0x22bb00d and 0x22bb135 the cursor advances 24 and the value
pointer is computed at row+20. The tree alternative calls 0x2391b20
and uses its second return register. The loads at 0x22bb04a and
0x22bb15d take four bytes. An empty input clears root and length.
A first item allocates 16 bytes, capacity four. Full buffers grow
by a request for one item of size four and alignment one. A singleton
bypasses sorting. Lengths 2 through 20 dispatch to 0x26cb640 whose
comparisons at 0x26cb679 and 0x26cb6a4 byte-swap the inputs. Longer
runs use 0x64e4e00 → 0x4f3f270. The leaf allocation is 56 bytes
aligned to eight and the builder call is at 0x22bb216.

The second empty S3 row covers [0x22bce50,0x22bd161). The
[round progression](../RE-008-node115-round-progression/) caller
0x2e112f0 scales its ring offsets by 248 and stores the lookup
pointer at rsp+72 before calling at 0x2e1173e. Displacements +0x65
and +0x164 in the collector both point to 0x294d600. This 291-byte
helper advances by 248 at 0x294d673 and alternatively calls the tree
iterator at 0x294d693. Its two membership searches call 0x57f54e0
and 0x4d37ea0. A selected key is returned with tag one followed by
20 bytes. The collector reserves 80 bytes on first success and
dispatches larger sorts through 0x64e4df8 → 0x4f3cef0.

## Interpretation and comparison

probe.rs specializes alloc's BTreeSet::from_iter with borrowed
L1Map values. Ipv4Addr represents four bytes ordered in network
byte order. This comparison does not identify the domain type.
The first map projects a reference. The filter_map returns its
copied value and supplies a zero lower bound. This accounts for
the initial allocation and growth without inferring an actual
filter predicate. The surrounding round types and separate sorts
supply compiler context only. The control replaces filter_map
with copied and yields 1,107 bytes.

Two links give 820/861 raw bytes and all 813 bytes outside twelve
four-byte PLT32 or GOTPCREL operands. census.json records the linked
and target destinations, symbols, addends, frame bytes, resolved
personality slots and matching LSDA header and 39-byte call-site
table. The CFI comparison excludes placement fields and trailing
DW_CFA_nop padding. No literal or vtable operands occur in the root.
All 877 mutation controls fail qualification as expected, including
source flips, target redirects and boundary changes. Each field
is also individually required.

In this link insertion sort matches all 127 bytes, and bulk push at
0x1d394c0 agrees on 1,399/1,496 raw and 1,396/1,396 outside 25 fields.
Their nested edges are unchecked and neither adds coverage. The
iterator trampoline reaches 503 bytes against 535. Reserve is 117
versus 142, and large sort is 286 versus 267. Allocator, error and
unwind bindings are checked by role. Transitive code and data,
indirect callers, full unwind linkage and whole-program placement
remain open. No gate change requested. Next isolate the source of
the extra 19 bytes in the large sort.

signers.rs instead projects the key and checks membership in a
second map. The value words provide layout only. Replacing the
filter with copied gives 1,177 bytes. The matched 785-byte
BTreeSet::from_iter has 744 raw-equal bytes, all 737 outside
twelve fields of the same kinds, and passes the same CFI and
LSDA checks. All 801 corruptions are rejected. In this link
0x1cdcdb0 matches 2,022/2,121 raw and all 2,021 outside 25 fields.
0x26c8910 matches all 234 bytes outside one field. The linked
Map::try_fold is 197 bytes against 291. Neither its exact predicate
nor its internal layout is established by the caller match. Reserve
is again 117 versus 142, and large sort is 313 versus 326. There
is no helper credit. bodies.bin contains the two unmodified linked
collectors in ascending target VA order.

## Reproduce

From the root with rustc 1.95.0 (59807616e), GNU binutils, cached
locked dependencies, Capstone 5.0.7 and pyelftools 0.33, run

```sh
p=research/work-items/RE-001-node115-filtered-row-sets
(cd "$p" && sha256sum -c MANIFEST.sha256)
tmp=$(bash "$p/build.sh")
python3 -B "$p/census.py" "$tmp" >work/filtered-row-sets.log
diff -u "$p/offline.log" work/filtered-row-sets.log
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Static only. build.sh stages the round packet's map and ordering
crates under work, with checked overflow, opt-level 3, five final
codegen units, ThinLTO and --emit-relocs. The two builds reproduce
.text and all comparison records. To regenerate, run the census
command with --write, then --register and make catalogue.

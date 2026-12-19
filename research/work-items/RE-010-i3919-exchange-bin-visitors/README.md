# RE-010 #3919 | Locus and ReserveAccumulator byte-sequence readers

Exchange, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and Rust compilation only. Two new first-party comparisons, 673/791 raw bytes and 667/667 outside operands.

## Locus observations

All addresses are ELF VAs with exclusive ends. In the 0x49abeb0..0x49b1baa
Locus reader, 0x49ad803 stores the sequence bounds at stack offsets
0x1c70 and 0x1c78 and clears the count at 0x1c80. At 0x49ad82a it
calls the separate 225-byte FDE 0x4814850..0x4814931. This is the short
path noted by [the order decoders](../RE-008-fam-a-order-decoders/README.md).
The [Locus field arms](../RE-008-locus-msgpack-fields-115/README.md) and the
two Expected descriptors distinguish the owner from other byte visitors.

* A null first pointer or equal bounds take the empty path at 0x4814869.
  The length is zero. The call at 0x481487d reaches 0x47d2d20 using the
  descriptor at 0x6499948 for "struct Locus with 16 elements" at 0x9101f3
  and the Expected vtable at 0x64978f8, method 0x5c4f180.
* With an element available, a count of usize::MAX branches to 0x4814924.
  The indirect overflow call uses slot 0x64df520 targeting 0x1681da0.
  The caller initializes zero. The overflow case is an internal boundary.
* Otherwise 0x481489d reads one unsigned byte, builds Unexpected and
  formats the error through 0x4892290. Slot 0x64dfed0 names 0x5c4f380.
  The second vtable at 0x649a8d8 has a zero-sized visitor whose method
  at 0x4d9c040 refers to "struct Context" at 0x7c8112. Both ordinary
  exits write the qword tag 2. There is no second byte load or success
  exit. This covers bytes 0 through 255 with any suffix by inspection.

## Reconstruction and controls

The derived Locus sequence visitor rejects the first integer because ctx
expects a structure. The 128-byte Context follows the field order in
RE-008-fam-a-order-decoders/state/l/src/agents.rs with stand-ins for nested
types. Later Locus fields are unreachable stand-ins. No ordinary Locus
map or array decoding or full layout is claimed. The transparent Error
adapter, roots and build options reuse the MIT
[CStaking probe](../RE-008-staking-cstaking-bin-48099b0/README.md).
The crate boundary preserves two error calls. The probe returns a Rust
Result. Tag 2 is inferred to be Err for this instantiation.

Two offline builds give the same post-ThinLTO STT_FUNC, operands and
unwind comparison. 187/225 raw bytes match, including all 185 bytes
outside six PC32, two PLT32 and two GOTPCREL operands. These are four
bytes each with addend -4. Exactly one of 112 equal-size FDEs matches
there. The next two have six and eighteen differences. check.py resolves
each operand to its observed target and compares all 225 placed bytes.
bodies.bin retains the unplaced object. CIE and CFA agree, no LSDA.
Ten shifted destinations, a bit flip at every byte, a shifted body
and both length changes fail. A u8 ctx accepts a first byte and yields
2,191 bytes. Outlining invalid_length in the adapter yields 226.

The replay follows both Expected vtables, checks the 25-byte Context
formatter after placement and compares the format string. The formatter
already belongs to l1-shared. No helper or peer credit. Same-build
comparisons for 0x5c4f380 (705 bytes), 0x57a6f70 (16) and 0x1681da0
(25) agree outside their own relocation operands. See census.json for
the masks. Their downstream references remain open. The other vtable
method 0x5c4f180 is bound by slot only. The error helpers 0x47d2d20
and 0x4892290 measure 101 vs 93 and 157 vs 154 bytes. The overflow
descriptor at 0x649cef8 has the same value.rs suffix and line 1096,
column 17. The remapped path has 63 bytes versus 64 in the node.
Observed destinations do not establish an independent link. Identity
remains open.

## ReserveAccumulator

The second reader is 0x48142e0..0x4814516, called by 0x496fad0..0x49716ef
at 0x49708b2. The [reviewed exchange inventory](../RE-010-i3919-exchange-owned-inventory/inventory.tsv)
assigns this record to exchange. The length descriptor at 0x6499928
points at "struct ReserveAccumulator with 4 elements" at 0x91015f.
The four length branches pass 0, 1, 2 and 3 with the same descriptor.
The first byte uses the Expected vtable at 0x649b5d8. Its method
0x4d9c150 names "tuple struct Spot" at 0x7d3a0d. This corrects the
u64 stand-in used for spot in the exchange-book harness for this path.

At 0x481439c the reader compares al with 9. Reaching the second slot depends
on the error helper returning tag 9. In the node, 0x4892290 constructs
tag 6 on ordinary returns as checked in
[the join-chain packet](../RE-015-node115-join-chain-decode/README.md).
Thus the later checks are observed compiler output. They do not show
a byte input that reaches the second field. Both ordinary error paths
store outer tag 1 via 0x48143c3.

The second byte has a separate call at 0x4814413 to 0x50bed80. The
114-byte helper is already registered. Its five operands resolve to
the Ntl vtable at 0x64a0b00, Unexpected GOT, display helper, type
format and custom error helper. The compiled helper matches all bytes
after placement and its method 0x50d8d10 refers to "tuple struct Ntl"
at 0x450200. The third slot has a length and counter check with no
value load. The fourth uses 0x649ac38, method 0x4d9c8c0, and "struct
DeterministicEma" at 0x7b9ed9. All three 25-byte visitor methods
compare equal after placing the one literal. No extra windows.

reserve.rs follows the MIT RE-008-alt-exchange-book-rmp record order
with a derived Spot and an outlined Deserialize for Ntl. The names
and inner scalar types, including the third f64, are sufficient
choices. Normal inputs, date conversion and full type identity remain
unresolved. Inlining Ntl gives 617 bytes vs 566. With it outlined,
486 bytes agree raw and 482/482 outside the 21 four-byte operands.
Only one of 105 same-size FDEs agrees. CIE and CFA match with no LSDA.
The same byte, length and shifted-operand controls apply.

## Reproduce

From the repository root with rustc 1.95.0, Python 3.12, pyelftools
and Capstone. build.py uses the locked RE-007-i3916-margin-table-u8-reject
dependencies and the exact compiler flags in RE-008-staking-cstaking-bin-48099b0/verify.py.
No resulting library is loaded.

```sh
p=research/work-items/RE-010-i3919-exchange-bin-visitors
d=$(mktemp -d work/locus-bin.XXXXXX)
for n in a b; do python3 -B "$p/build.py" "$d/$n"; done
python3 -B "$p/check.py" "$d/a" "$d/b" > "$d/replay"
cmp "$p/offline.log" "$d/replay"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x48142e0 --stop-address=0x4814516 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x49ad803 --stop-address=0x49ad834 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x4814850 --stop-address=0x4814931 artifacts/node/115/hl-node
```

Creation used check.py with --write and then --register through the
RE-008-alt-state-decoders registrar, followed by make catalogue.

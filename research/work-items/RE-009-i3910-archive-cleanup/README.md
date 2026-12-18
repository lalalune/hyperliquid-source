# RE-009 #3910 · System transactions and map cleanup in archive reads

Storage research allocation, Rust core and alloc dependencies. Linux x86-64
node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base b720979696. All addresses are ELF virtual addresses.

## Evidence

The [point task output](../RE-009-i3910-point-output/) reaches the
792-byte Result destructor at 0x2a978d0. Its 0x2a97994 call releases
the elements of the vector at +0x390. The wrappers at call sites
0x2ac26c7 and 0x230e723 also reach 0x2327e80. The Result destructor
separately frees capacity times 288 bytes at 0x2a979b2.

At 0x2327e80 the empty case returns without reading the buffer.
The loop advances by 0x120, calls 0x23097b0 for the transaction and
skips the receipt at +0xe0 if its first word is 1 << 63. Otherwise it
calls 0x2310540. A transaction unwind checks the same receipt before
joining cleanup of the remaining elements. The call at 0x2327f0f
uses a separate element destructor, 0x230d220, on this path. This
agrees with the archive SystemTxWire layout. It does not identify
the original Rust type name or establish a unique storage owner.

## Implementation and comparison

The [archive probe](../RE-009-node115-archive-value-ownership/) previously
gave 431 bytes for the 173-byte inner drop. The new probe takes addresses
of drop glue for Vec<SystemTxWire>, TransactionWire and ReceiptWire.
It retains dead code and uses LLVM inline threshold 150 in the final
object. Threshold 225 changes the 99-byte item to 212 bytes.

| Half-open extent | FDE | Object equal | Outside RELA | Placed | LSDA bytes |
| --- | --- | --- | --- | --- | --- |
| 0x230d220..0x230d283 | 0x10f46ec | 83/99 | 79/79 | 99/99 | 28 |
| 0x2327e80..0x2327f2d | 0x10f86d0 | 145/173 | 145/145 | 173/173 | 36 |
| 0x2435970..0x2435b0b | 0x110b8a4 | 380/411 | 371/371 | 411/411 | 40 |
| 0x24812e0..0x248148e | 0x1111ee4 | 387/430 | 382/382 | 430/430 | 60 |
| 0x24af750..0x24af8d4 | 0x11152b0 | 349/388 | 348/348 | 388/388 | 48 |

The [records](census.json) contain the full object bodies, symbol names,
field offsets, kinds, addends, destinations and exception bytes. Only the
44 four-byte RELA operands are excluded in the intermediate comparison.
[bodies.bin](bodies.bin) holds compiler output after S + A − P placement,
with zero remaining masks. No target displacement from either body is
used to set its own field. Bindings come from these independent checks.

* Exactly one 99-byte FDE has the first 18 compiler bytes before the
  transaction call. Both functions bind the same two field destructors,
  pinned by body hash from [alt decode](../RE-011-alt-evm-decoders/)
  and the [same-extent census](../RE-002-i3929-harness-same-extent-census/).
* _Unwind_Resume goes through PLT 0x63f0a50. The panic_in_cleanup GOT
  slot 0x64df4c0 resolves to 0x1680cab. The CIE at 0x103d604 agrees
  outside the personality field, which resolves via 0x64efa28 to
  0x5cad7b0. FDE size, range, augmentation and CFI agree after checking
  CIE, start and LSDA references separately. Exception tables agree
  at 0x20e088 and 0x2102f0.
* [Offline checks](offline.log) reject shifted starts, truncations,
  shifted LSDAs, a one-bit change at each placed byte and an independent
  one-byte destination change at each field.

## Read-precompile cleanup

The final field at +0x3a8 has two paths. Calls from 0x2a97a78 and
0x2aaa2c5 reach the consuming tree iterator drop at 0x24812e0.
Calls from 0x2a97a97, 0x2a97aa2, 0x2a97aef and three sites in
0x2aaa230 reach 0x24af750, releasing slices of 56-byte pairs.
[maps.rs](maps.rs) uses the archive's nested UniqueMap types, retaining
the next and drop paths for both levels. With two codegen units and
overflow checks off in this object, both specializations include the
inner map dispatch. This is a separate compiler context from probe.rs.

The checker follows the emitted calls and compares four already
registered children outside their compiler fields, including CFI and
LSDA. The outer dying_next at 0x2442b80 has 938 bytes. The inner
iterator, inner slice and pair at 0x2483990, 0x24abca0 and 0x24aecf0
have 231, 186 and 298 bytes. This gives the [layout witnesses](../RE-002-node115-l1map-nested-drops/)
an archive-specific instantiation. The allocator slot at 0x64df4a0
resolves to 0x635de30.

The iterator's unwind guard can be located without the call operand
at 0x248147b. Of all 411-byte FDEs, three agree on the first 25 bytes.
Only 0x2435970 agrees after placement using the same children and
runtime slots. 0x38f5730 and 0x51c0000 fail and receive no credit.
The three map exception tables agree at 0x21adc4, 0x21e16c and
0x220ab8. The four children are excluded from the five new rows.

## Reproduce

From the repository root on Linux x86-64 using fresh output directories,
rustc 1.95.0, Python 3.12.3 and pyelftools 0.33. The build reuses the
archive probe's locked dependencies offline. Empty RocksDB and Snappy
archives support compilation only. The comparison reads relocatable
objects. No linked probe or captured program is executed.

~~~sh
d=research/work-items/RE-009-i3910-archive-cleanup
(cd "$d" && sha256sum -c MANIFEST.sha256)
for i in a b; do
  bash "$d/build.sh" "$i"
  bash "$d/maps.sh" "$i"
  python3 -B "$d/census.py" "$i" >"work/archive-cleanup-$i.log"
  cmp "$d/offline.log" "work/archive-cleanup-$i.log"
done
python3 -B "$d/census.py" a --register
make catalogue
~~~

## Limits

Both builds reproduce the five selected bodies. Their callees remain
separate comparisons. This TransactionWire is 591 versus 637 bytes and
ReceiptWire has only 23/239 raw bytes equal despite equal lengths.
Neither callee nor any wrapper receives additional credit. The 792-byte Result destructor remains open.
The next question is whether both the map and vector paths can be
inlined into that destructor with the target's helper boundaries. No claim for the full row,
allocator, indirect dispatch data, integrated link or identity gate.

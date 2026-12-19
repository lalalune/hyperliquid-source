# RE-001 #3906 · Which lookup supplies the writable price level?

Foundation, Linux x86-64 hl-node #115. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 6b159483d3. Static ELF VAs, half-open extents. The foundation
inventory lists both lookups as leads. The compiled method is the shared
[base L1Map](../../../src/node115-base/src/l1_map.rs) used by orderbook
callers. Only the two lookup FDEs are registered here.

## Observations

| Lookup | FDE | Direct call | VecDeque search | Helper FDE |
| --- | --- | --- | --- | --- |
| 0x2dcfc90..0x2dcfd95 | 0xd94ff8 | 0x2dcfd36 | 0x24c8ac0..0x24c8c25 | 0xd181e0 |
| 0x4de3c00..0x4de3d05 | 0xf22b5c | 0x4de3ca6 | 0x57f3ce0..0x57f3e45 | 0xf96b70 |

The caller at 0x23ebea0 takes the side byte at +0xd2, selects the original
or negated price, and selects a map at a 32-byte stride. At 0x23ef98e it
passes the key by reference. The [reduce queue](../RE-010-node115-exchange-perp-reduce-queue/)
uses this result for partial size replacement. The callers at 0x5901dd0
and 0x5909b30 have the same operations at the calls 0x5904fe8 and
0x590cd48. All three move RAX to R9 at call site +30 before calling
the size update at +33. These are checked instruction boundaries.

In the two consumers, 0x25da3e0 and 0x5192060, R9 moves into RBX at +0x21.
The null test at +0x104 guards a read from RBX+0x70. The normal path
subtracts and adds, then stores through the same pointer at 0x25da513
and 0x519219b. The upper underflow path additionally writes zero at
0x5192181. This supports a mutable lookup and the total field from
[the fill study](../RE-010-node115-exchange-perp-fill-size/). The
consumers have separate code and receive no comparison credit.

## Compiled interpretation and controls

[The specializations](level.rs) use a signed i64 key and an eight-aligned
128-byte level model. Only the +0x70 field is identified in this model.
Negating the map's first word selects the tree on signed overflow.
The tree path returns null for an absent root or a leaf miss, compares
signed keys at node +0x588 and advances values by 128. The count at
+0x5e2 and the child array at +0x5e8 bound this search. The deque path
rejects an unsuccessful search and checks the index against length
before wrapping by capacity and returning row +8 at a 136-byte stride.

Two clean builds give one source body for both addresses. Shared and
mutable lookups compile identically, including the search bodies. The
consumer stores distinguish writable use. Source spelling and private
level fields remain open. Changing the price to u64 produces 245 bytes,
and reducing the value to 120 bytes gives 222. Neither qualifies.

[lookup.py](lookup.py) reuses the membership packet's frame checker and
the state decoder comparator. Among 92 indexed 261-byte functions just
these two qualify. They match 257 and 259 bytes raw, respectively,
and 514/514 outside the two PLT32 operands at +167, addend -4.
Each call must resolve to its own compiled helper match. Swapping the
two bindings fails. Both helpers match all 357 bytes without relocations
and are the only matches among 124 indexed functions of that length.
They are already registered by the [level conversion](../RE-006-level-conversion-2343820/)
and [signed searches](../RE-001-i3906-b-key-search/) packets.
The checker rejects both one-byte boundary shifts and a low-bit change
at each byte for all four functions. CIE bytes, CFI, FDE extents and
absence of LSDA agree. There are no indirect calls or static data or
vtable references in the four bodies. Final link placement, full caller
closure and foundation identity remain open. No gate change.

## Reproduce

Run from the repository root on Linux x86-64 with Python assertions
enabled. [check.sh](check.sh) uses rustc 1.95.0 with four codegen units,
local ThinLTO and std only. No Cargo graph or executable is needed.
[offline.log](offline.log) has versions, input hashes and raw bytes.
[census.json](census.json) pairs each operand and frame with the target.

```sh
p=research/work-items/RE-001-node115-level-lookup-2dcfc90
bash "$p/check.sh" >work/lookup-repeat.log
cmp "$p/offline.log" work/lookup-repeat.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

To regenerate, use a fresh directory with `bash "$p/check.sh" work/build-level --write`,
then `python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --register`
and `make catalogue`. Next check the upper consumer's exceptional path
against the lower one beyond the +0x70 stores.

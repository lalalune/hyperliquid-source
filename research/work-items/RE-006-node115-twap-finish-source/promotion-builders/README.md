# RE-006 #3915 TWAP ring to tree builders

Orderbook, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Comparison base 4252503d2f7cf85cdac2b43b21f420d056f9a70f.
Use the two builds from tree-promotion, keeping their locked Cargo inputs,
and compile a separate negative variant.

## Reproduce

Run from checkout root with Python Capstone and cached dependencies.
The first command builds both positive objects in fresh directories.
Only static inspection of the node and generated objects is required.

```sh
b=research/work-items/RE-006-node115-twap-finish-source/promotion-builders
bash "$b/../tree-promotion/build.sh" work/3915promotion
bash "$b/negative.sh" work/3915promotion
python3 "$b/compare.py" work/3915promotion >work/3915builders.log
diff -u "$b/compare.log" work/3915builders.log
```

## Evidence

Change types: non-ui
Test results: Both builds agree. Both complete FDEs decode and match.
816 byte mutations, 18 shifted destinations and two negative placements
rejected. make verify catalogue-check passed on the comparison base.
Runtime logs: compare.log includes compiler identities, source and target
hashes, xrefs, section hex, control hex, relocation records and placed hex.
Proof of change: The preceding packet matched the shared collector only.
The enclosing Rust BTreeMap FromIterator now matches both previously
unregistered callers. Propose rust-alloc dependency registrations at these
ELF virtual addresses.

| Insertion call | Builder range | bulk_push | driftsort_main slot and value |
|---|---|---|---|
| 0x4dd198f | [0x516eb70,0x516ed08) | 0x4cb5ea0 | 0x64e58c8 → 0x4f36890 |
| 0x4dd79ff | [0x515c7b0,0x515c948) | 0x4cac700 | 0x64e54a8 → 0x4f40b40 |

## Implementation and comparison

At +0x2c both builders collect the ring via 0x5b6fe00. For lengths 2
through 20 they call insertion_sort_shift_left at 0x53e8330. At 21 or
more they use stable driftsort, including the 64-entry promotion case
identified in order-storage. Nonempty input reaches bulk_push at +0xd3.
The comparator checks registered helper body hashes, dynamic slot values,
the collector symbol and the unwind import. Each 408-byte body differs at
34 bytes before placement and zero after four PLT32 and five GOTPCREL
fields use destination minus field VA minus four. No masks.

Replacing the representative bool with a three-state u8 enum preserves
size and relocation positions but changes +0xa3 from 3 to 4, the immediate
stored at stack offset 0x6a. This is consistent with a nested optional
state using the payload niche. The original field type remains unknown.
Negative placement holds destinations fixed to isolate that byte.
No exception table, runtime behavior, caller equivalence or full gate claim.
Next isolate the two ring insertions at 0x57e9850 and 0x57eadd0 and test
whether they share one VecDeque implementation.

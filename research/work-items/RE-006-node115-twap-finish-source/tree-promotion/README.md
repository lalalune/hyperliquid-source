# RE-006 #3915 TWAP promotion input

Orderbook on Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Build started on 579ec7dbd4176c4bdead94f6cefa4086c0e01c87 and comparison ran
on 7e6f972e5e68d29c49b9c362624ea0f285371f67. This follows the two previously
uncompared promotion branches in the order-storage packet.

## Reproduce

From checkout root, with cached locked crates and Python Capstone, choose
a fresh output directory. No captured executable runs.

```sh
p=research/work-items/RE-006-node115-twap-finish-source/tree-promotion
bash "$p/build.sh" work/3915promotion
python3 "$p/check.py" work/3915promotion >work/3915input.log
diff -u "$p/compare.log" work/3915input.log
```

## Evidence

Change types: non-ui
Test results: Two offline ThinLTO builds agree on section bytes and relocation
records. All 530 one-byte corruptions and five shifted destinations rejected.
Runtime logs: compare.log includes tool versions, hashes, ELF VA extents from
readelf, selected xrefs, raw and placed bytes, dynamic slots and unwind import.
Proof of change: Calls at 0x4dd198f and 0x4dd79ff reach 0x516eb70 and
0x515c7b0 respectively. Both call the same previously unregistered function
at +0x2c. Propose rust-alloc SpecFromIter [0x5b6fe00,0x5b70012).

## Implementation and comparison

tree.rs collects a VecDeque of 112-byte entries into a BTreeMap. Its
intermediate Vec collector matches the entire 530-byte FDE. The two runs of
the copy loop handle the tail and wrapped prefix of the ring. At 0x5b6fe68
the head is loaded from +16 and at 0x5b6fe97 and 0x5b6ff23 the scales are
112. The payload is an aligned 104-byte representative with a bool at +34.
This does not identify the original fields or allocator revision.
15 bytes differ before placement and zero after four GOTPCREL fields and
one PLT32 field are resolved as destination minus field VA minus four.
No masks. The comparator checks the registered helper labels and ELF
relative relocations. Unwind execution and exception tables remain unchecked.
No full component gate requested. Next compare the enclosing map builders.

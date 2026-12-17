# RE-006 #3915 TWAP occupied and vacant entry reconstruction

Orderbook, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Built on 2843bd1724309b0ab993db51e0b5543e388f94fe and compared on
5a3253c934e424d4895c21dab21b7f1d69e8224b.

## Reproduce

From the repository root with fresh work directories, cached crates,
rustc 1.95.0, Python Capstone and GNU binutils. Versions and object inputs
are recorded in compare.log. Only independent test code executes.

```sh
p=research/work-items/RE-006-node115-twap-finish-source/entry-rust
bash "$p/build.sh" work/3915entry
python3 "$p/compare.py" work/3915entry >work/entry-compare.log
diff -u "$p/compare.log" work/entry-compare.log
bash "$p/test.sh" work/3915entry >work/entry-tests.log
diff -u "$p/tests.log" work/entry-tests.log
```

## Evidence

Change types: non-ui
Test results: Both offline locked ThinLTO builds agree on the section,
relocations and two referenced data records. 3280 boundary cases passed.
Three Rust mutations failed. Six immediate changes and 602 instruction
substitutions rejected. make verify passed on both bases. catalogue-check
failed on both with "Stale catalogue: README.md; run make catalogue"
before staging. Shared files unchanged.
Runtime logs: tests.log and compare.log include the static replay of
order-insert/edges.py, raw section and target hex and operand differences.
Proof of change: The preceding separate-arm experiment emitted 1600 bytes.
Using a common occupied entry accessor and a separate shrink operation
yields 1354 bytes with the same instruction order as both 1360-byte FDEs.

## Reconstruction

tree.rs models the 104-byte payload with an aligned two-state byte at +34.
This is a layout representative. No claim about the original field types.
On entry even an externally supplied tree below 32 shrinks before lookup.
A miss at or above 64 promotes a ring. A hit replaces the payload and
returns the old value. The vacant tree arm uses insert_entry. Both vacant
arms consume the resulting occupied entry, accounting for the surprising
post-insertion bounds check before writing the None marker. This extends
the logical UserOrders evidence to small input trees and native-size
payloads without changing the public tracker projection.

cases.rs checks every insertion position and hit for nine sizes using
a sorted linear oracle, four ring head preparations and tree input.
It includes unsigned maximum keys, both boolean states and full payload
checks. The implementation and tests stay in this packet for comparison.

## Full function comparison and limits

ELF VA ranges [0x4dd1790,0x4dd1ce0) and [0x4dd7800,0x4dd7d50).
Raw same-offset equal counts are 803 and 802 respectively with six
missing bytes each. No truncation or padding for instruction comparison.
301 instructions per body agree under these explicit rules.

- All 29 jumps retain mnemonic and destination instruction ordinal.
  Alignment NOPs retain their ordinal but can differ in encoding.
- Frame size is 0x108 versus target 0xf8. Target RSP offsets from 0x20
  through 0x88 shift by +32 before ordinal 261 (zero based). From 0x90
  through 0xa0 they shift by -112. From 0xa8 up they shift by +16.
  Other stack slots retain offsets. The vacant return at ordinal 261
  reuses +0x20 in both. This compares operands without proving lifetimes.
- Each of 13 external instructions keeps its opcode bytes and binds its
  relocation by symbol role and order to the decoded target destination.
  The message matches. Rust location metadata differs (tree.rs line 25
  column 51 versus base/src/l1_map/entry.rs line 64 column 17).
  Other instructions require direct byte equality.

No exact window registration or gate. This does not prove exception tables,
transitive helper equivalence, live payload identity or runtime behavior.
Next isolate the lifetime of the promotion result relative to the vacant
return buffer to recover the target stack allocation.

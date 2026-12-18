# RE-007 #3916 · ReferenceOracle binary fallback at 0x483cdf0

Risk, Linux x86-64 node #115, artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 5f7d912e51. Can the byte-sequence rejection and both map cleanup
paths be recovered in one Rust build? Previously an uncompared type lead in
RE-007-node115-risk-function-inventory. One new first-party comparison,
unmatched. No gate change.

## Evidence

Addresses are ELF VAs with exclusive ends. The direct call at 0x4c0f889
inside [0x4c0e870,0x4c10f0d) passes a cursor pair and zero count to
[0x483cdf0,0x483d218), FDE 0x12cdf78. The entry checks the first pointer
for null and equality with the end. Three empty paths use 0x47d2d20
with indices 0, 1, 2 and the 38-byte expectation at 0x9115da reached via
0x6499d58. The text names ReferenceOracle with four elements.
The overflow exits share the location serde_core/src/de/value.rs:1096:17.

* Byte reads feed 0x588fd70 at 0x483ce6e and 0x58965e0 at 0x483cf00.
  Their Expected vtables differ (0x64b1b90 and 0x64b1550), but both
  point to 0x5941c70 and the same 29 bytes at 0x9385cf. Each formats
  an unexpected integer against "a map or a sequence of tuples".
* The third byte at 0x483cf98 is rejected inline. Vtable 0x649ab38
  selects method 0x4d9bf80 and "struct ReferenceOracleConfigs".
  There is no fourth byte load. In the rebuilt specialization even
  the second byte is unreachable because the first map rejects every
  unsigned byte. Ordinary MessagePack maps and arrays are out of scope.
* Cleanup tests the high-bit sentinel for the tree representation.
  At 0x483d0fe the shift by five gives the second ring's 32-byte stride.
  The first ring drop at 0x483d168 precedes the multiply by 72 at
  0x483d17e. The sign-bit-plus-one value marks the outer error result.
  The 418-byte deque drop 0x585d220 also agrees outside RELA with this
  model's nested map at pair offset 16.

## Implementation and comparison

oracle.rs uses the rmp-serde 1.3.0 binary fallback shape from decode.rs,
a SeqDeserializer over copied slice bytes. Map and config visitors model
only byte rejection. The names ktm, utl, roc and pxdg and fourth-field
default follow the MIT RE-008-alt-oracle-hip3-template oracle_hip3.rs
hypothesis. Keys, padding, config and tracker payloads are layout models.
The visitor does not recover successful field semantics. Keeping a pointer
to the second owning iterator's next method makes dying_next a shared
callee. Without it the build gave 932 bytes and a call to the tree drop.
A plain derived config in a separate layout trial instead retained a third
out-of-line visitor and a fourth field path.

The two builds reproduce the same complete 1,064-byte STT_FUNC and
relocations. **376/1,064 bytes agree raw.** No mask is registered.
Thirteen of 33 four-byte operand positions move, so a common mask would
subtract unrelated bytes. records.json stores separate source and target
offsets and the observed destinations. These do not predict linker placement.

The 219 source instructions pair to 219 of 220 target instructions.
The target adds an eight-byte store at +141 to [rsp+0xa0], reorders
two load/store groups and uses a four-byte alignment NOP at +828 where
the build uses twelve bytes at +820. Both reach the loop at +832.
The source reserves 0x118 instead of 0x128 bytes. The comparison lists
31 stack operand differences, checks all 29 branch destinations after
pairing and keeps these differences out of identity claims. CIE,
personality, types and filters agree. CFA offsets differ by 16 twice
with four further padding bytes in the object. Of 14 LSDA sites the
first length and four subsequent starts increase by eight in the target.
All landing pads and actions agree.

Ten helper bodies are selected through actual caller relocations. Nine
agree outside their own RELA fields, including both 125-byte visit_u8
instances, which share one object byte pattern. No helper is registered
again. The 938-byte dying_next at 0x51df460 differs at 768 positions
outside source fields. Its target deallocations use 0x170 and 0x1d0,
which rule out the original packed 20-byte key plus u64 trial (0x140
and 0x1a0, 771 differences). The submitted model uses a 24-byte key.

The first attempted outer key/value split of 8/64 gave a 241-byte
tree drop versus 248 at 0x5247c20. The target indexes values at
stride 0x38 and base 0xb8. The 16/56 split reproduces the 248-byte
function outside its seven fields, without changing the 72-byte
deque stride or nested map offset. These sizes constrain layout,
not the meaning of the key or tracker. GOT bodies, object vtable identity, linked data, helper
unwind, enclosing decoder and whole-component equivalence stay open.
Next compare dying_next block order with the two-unit build in
RE-002-node115-l1map-drop-layouts and trace the extra store.

## Reproduce

From the repository root on Linux x86-64. Requires the sibling
RE-007-risk-margin-bin static helpers, capstone and pyelftools.
The dependency builds can be reused from that packet. Only synthetic
Rust tests execute. The analysis is static and limited to the listed
extents, references and selected data.

```sh
p=research/work-items/RE-007-risk-oracle-bin
for i in a b; do
  cargo +1.95.0 build --manifest-path src/node115-risk-question-rmp/Cargo.toml --release --locked --offline -j5 --target-dir work/ob-deps-$i
done
bash "$p/run.sh" >work/ob.log
sed -n '/^node #115/,$p' "$p/offline.log" >work/ob-static.log
sed -n '/^node #115/,$p' work/ob.log | diff - work/ob-static.log
sha256sum -c "$p/MANIFEST.sha256"
objdump -d -Mintel --start-address=0x483cdf0 --stop-address=0x483d218 artifacts/node/115/hl-node
python3 -B "$p/register.py"
make catalogue
make verify catalogue-check
```

Pass --write to run.sh to regenerate bodies.bin and records.json.
offline.log retains both raw sides and the compiler versions. Tests
exercise empty input, all 256 first bytes alone and with a suffix
against bin8 decoding, layout and isolated second and third rejection.
The comparator rejects 65 single-bit changes covering 29 branch
displacements, 33 target fields, stack allocation, one stack reference
and the extra store. These controls validate the comparison only.

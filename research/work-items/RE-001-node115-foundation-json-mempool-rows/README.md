# RE-001 #3906 · Mempool address-to-transactions JSON rows

Foundation. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 2f79f55dce. Does the map at 0x375d140 read 20-byte keys
and vectors of timestamped transactions?

## Evidence

One complete .eh_frame range [0x375d140, 0x375d4a6) in ELF VAs.
0x4038740 references Mempool and address_to_txs. It calls 0x3c8dd60
at 0x4038af4 and 0x4038bf9. That function calls this map visitor at
0x3c8df92 and a sequence visitor at 0x3c8de51. Both visitors reach
0x3cc3be0 and 0x3da4ed0. The compiled sequence independently qualifies
at 0x37725a0 (518/570 raw). It is already counted by foundation-smallmap-
content-wave5, whose ContentDeserializer label needs separate review.
No changes to that registration or credit for the sibling here.

The map calls 0x3d42be0 at +0xd9. Both paths through that key reader
pass 20 to 0x167a9c0 through slot 0x64e1e48. Growth at 0x43bc3d0 uses
48 bytes for the outer row. The colon test at +0x160 branches away on
a different delimiter. The checked increment can reach the overflow
location via +0x16d. At +0x17f the value call to 0x3fc6850 leads to
0x38afc60, which copies 352-byte elements and calls 0x3f64890.
This reads through 0x3fd2100 to 0x472e8c0 (foundation-json-time)
and calls 0x4065df0, which names TransactionSignedWire, signature and
transaction. The next conversion goes through 0x64e22b8 to 0x176d6c0.
The inner vector and outer cleanup both reach 0x3d85960.
At +0x1e7 available capacity skips growth. Duplicate rejection at
+0x24e leads to the duplicate key literal at 0x79dce8.

## Implementation and comparison

The probe instantiates the MIT RE-011-alt-evm-decoders types and L1Map
with Address and Vec of (Time, TransactionSigned). This inference covers
the foundation visitor only. The probe's transaction conversion leaves the
hash unset. Neither the actual conversion nor transaction behavior is claimed.
Seven codegen units produced 875/870 map and 579/570 sequence bytes.
Sixteen reproduced both extents. Two clean builds agreed on the saved map
body and record. One qualified function, zero raw-equal, 798/870 bytes
equal raw and 790/790 outside 20 four-byte PC32, PLT32 or GOTPCREL fields
with addend -4. Replacing the value call with the key or error reader
and mutating each displacement pass masking but fail operand binding.
A shifted start and changed opcode fail comparison. LSDA bytes agree.
CIE/FDE comparison checks the personality slot, CIE reference, initial
PC and LSDA pointer separately from the remaining bytes.

## Results and limitations

Vector drop at 0x36d4b30 qualifies. The 195-byte row drop differs.
The key, vector reader, peek_error, collector and cleanup helpers measure
746/300, 647/711, 207/102, 487/481 and 413/429 bytes compiled/target.
The checked serde_json read.rs Location at 0x647dd08 differs in path
and line (target 570:9, probe 597:9). No helper registration or data,
vtable, allocator, link layout or whole-ELF closure. No gate change.
Next isolate the fixed-width key conversion behind the two indirect calls.

## Reproduce

Linux x86-64, rustc 1.95.0, LLVM 22.1.2, Python 3.12, Capstone 5,
pyelftools and GNU c++filt. Use fresh output directories at repository
root with assertions enabled. Cargo.lock and build.sh pin offline release
settings, ThinLTO, overflow checks, v0 symbols and sixteen codegen units.
Only objects and static target bytes are read. No candidate or capture runs.

```sh
p=research/work-items/RE-001-node115-foundation-json-mempool-rows
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
for i in 1 2; do bash "$p/build.sh" "work/mp20-$i"; done
python3 -B "$p/replay.py" work/mp20-1 work/mp20-2 >work/mp20-replay.log
cmp "$p/offline.log" work/mp20-replay.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

Initial capture used replay.py with --write. Registration uses the census.py
command with --register followed by make catalogue.

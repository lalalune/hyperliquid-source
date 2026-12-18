# RE-001 #3906 · JSON block hash rows

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 788c935125. Does the block_hashes path use a 64-byte row
consistent with a U256 key and a fixed 32-byte hash?

## Evidence

Complete .eh_frame range [0x3752ce0, 0x3753017), ELF virtual addresses.
The EvmState reader at 0x40ea0d0 calls 0x3c897d0 at 0x40ea38c,
0x40ea545 and 0x40ea7ed. Its references at 0x40ea5da and 0x40ea920
lead to the two-field struct description and block_hashes. At 0x3c89a16
the map reader calls this visitor. After checking for a key at +0xb4
it calls 0x43c46f0 at +0xda and 0x3d411c0 at +0x16d. Insertion and
cleanup scale by 64 at +0x68 and +0x251. The growth slot at 0x64e6980
resolves to 0x43bbb80, which loads 64 at +0x2c. Collection at 0x3cb2780
can lead to the duplicate key path.

## Implementation and comparison

This MIT probe uses L1Map, U256 and B256 from RE-011-alt-evm-decoders.
The generic map visitor belongs to foundation. No EVM helper is claimed.
A single map with U256 or an out-of-line BlockNumber newtype gave 807
bytes with a combined key call. A key seed specialized by value and a
second instantiation with u64 keys produce separate has_next_key and
key reads for BlockNumber. The u64 control measures 675 bytes. The
64-byte stride and EvmState context support this model. The visitor alone
does not uniquely identify the key type or its accepted string grammar.

Two clean builds agree on all recorded results. One relocation-qualified
visitor and zero raw-equal functions. 774/823 bytes match raw, 767/767
outside 14 four-byte PC32, PLT32 and GOTPCREL fields with addend -4.
census.json records every binding, helper measurements, hashes and LSDA.
LSDA bytes agree. The CIE personality, FDE CIE reference, initial PC and
LSDA pointer fields are checked separately from remaining unwind bytes.
Replay checks end of map, key failure, missing colon, value failure,
growth and duplicate branches. A shifted start and opcode flip fail.
Changing any displacement or interchanging key and value readers passes
the mask and fails binding.

## Results and limitations

has_next_key and custom error qualify in separate unregistered comparisons.
Key reader 148/265, value reader 1556/1692, growth 88/100, peek_error
207/102 and collector 450/444 differ in compiled/target length. The
panic Location is serde_json/src/read.rs 597:9 in the probe versus
570:9 in #115. No recursive helper, allocator, data, vtable or whole-ELF
closure. No gate change. Next check which conversions survive in the
0x43c46f0 to 0x43bfb80 key path.

## Reproduce

Linux x86-64, rustc 1.95.0, LLVM 22.1.2, Python 3.12, Capstone 5,
pyelftools and GNU c++filt. Use fresh output directories at repository
root with assertions enabled. Cargo.lock and build.sh pin offline release
settings, ThinLTO, overflow checks, v0 symbols and sixteen codegen units.
Only objects and static target bytes are read. No candidate or capture runs.

```sh
p=research/work-items/RE-001-node115-foundation-json-block-hashes
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
for i in 1 2; do bash "$p/build.sh" "work/bh-21-$i"; done
python3 -B "$p/replay.py" work/bh-21-1 work/bh-21-2 >work/bh-21-replay.log
cmp "$p/offline.log" work/bh-21-replay.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

Initial capture used replay.py with --write. Registration uses the census.py
command with --register followed by make catalogue.

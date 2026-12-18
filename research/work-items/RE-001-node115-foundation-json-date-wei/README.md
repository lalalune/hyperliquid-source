# RE-001 #3906 · Date-keyed JSON quantity rows

Foundation. Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference a0572ffb6c. Does the JSON map path of Aqav2TokenInfo
use the same 16-byte row collector as its sequence and MessagePack paths?

## Evidence

The complete .eh_frame FDE spans [0x3738670, 0x37388bc) in ELF VAs.
0x405e090 references the eight-element Aqav2TokenInfo string at 0x7c267e
and calls 0x3c7ab00 at 0x405e997 and 0x405fab3. Its map arm calls this
visitor at 0x3c7ad32. The sequence call at 0x3c7abf1 goes to 0x379c3b0.
Both visitors and MessagePack visitors 0x3760e80 and 0x376d430 share
0x3cbf9b0. Growth through 0x64e6628 resolves to 0x43bbbf0, which loads
16 at +0x2c. The key path at 0x3f47d40 calls 0x44ebd10, registered as
chrono's NaiveDateVisitor. The value call reaches 0x434eb30.

## Implementation and comparison

The MIT probe adapts the withdrawal queue visitor, using chrono 0.4.38
NaiveDate with the RE-008-alt-oracle-hip3-template Wei and L1Map.
Date and Wei are inferred. The shared collector also qualifies in this
build with 382/408 raw bytes. No additional visitor or helper credit.

Two clean builds reproduce the same records. One relocation-qualified
visitor, zero raw-equal bodies. 542/588 raw bytes agree and all 536
bytes outside 13 four-byte PC32, PLT32 or GOTPCREL fields with addend
-4 agree. census.json records every offset, symbol and destination,
digests and unwind evidence. The CIE, FDE and LSDA check accounts for
personality, CIE reference, initial PC and LSDA pointer separately.
Replay checks end of input, key and value errors, growth and duplicate
branches and the duplicate key literal. A shifted start and flipped
opcode fail. A datetime key helper, bare u64 reader and another 16-byte
collector pass masking but fail binding, as does each mutated displacement.

## Limitations

Probe/target helper lengths differ for next_key_seed (414/188), peek_error
(207/102), the Wei reader (1,608/1,374) and growth (88/100). The panic
Location is serde_json/src/read.rs 597:9 vs 570:9. No exact nominal type,
recursive, data, vtable or linked ELF closure. No gate change. Next
compare the inlining of the chrono visitor in the key helper.

## Reproduce

Linux x86-64 with rustc 1.95.0, LLVM 22.1.2, Python 3.12 with assertions,
Capstone 5, pyelftools and GNU c++filt. Use fresh outputs at repository
root. Cargo.lock and build.sh select offline release ThinLTO with overflow
checks, v0 symbols and 16 codegen units. Only static bytes and compiler
outputs are read. No candidate or captured program runs.

```sh
p=research/work-items/RE-001-node115-foundation-json-date-wei
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
for i in 1 2; do bash "$p/build.sh" "work/date25-$i"; done
python3 -B "$p/replay.py" work/date25-1 work/date25-2 >work/date25-replay.log
cmp "$p/offline.log" work/date25-replay.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

Initial capture used replay.py with --write. Registration uses census.py
with --register followed by make catalogue.

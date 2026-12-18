# RE-001 #3906 · Proposal JSON object visitor

Foundation, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 3c416e953e. Does the L1TxHash and Proposal sequence model
also explain the object arm, including its two equal-size cleanup functions?

## Evidence

ELF VA [0x372d060,0x372d3ee), FDE 0x1202fc0. The dispatcher at 0x3ca8230
calls the sequence arm at 0x3ca8321 and the object arm at 0x3ca8462.
The latter calls 0x41fa740 for the key and 0x3f48c80 for the value.
The call at 0x3f48d17 reaches 0x4009ad0, which loads the seven-field
Proposal descriptor, title and votes. The two overlapping dword loads
at 0x372d13a and 0x372d13e copy seven bytes of the key before the
value call. The row copy length at 0x372d0dd is 160. Both reader errors
branch to 0x372d266. Exhaustion reaches 0x372d2da and collection at
0x372d303. The duplicate branch reaches 0x372d34d. The MessagePack
visitor at 0x3764c00 references L1TxHash and shares the collector
0x3cba660 and destructor 0x3d95770.

## Implementation and comparison

The MIT Rust probe in RE-001-node115-foundation-json-signer-proposal
(ec97d88cb2) retains both consuming iterator directions for the ballot
map and user set, two StrRead entry paths and both signer and proposal
readers. It uses a derived L1TxHash wrapper over Hash32. A preliminary
16-unit standalone wrapper model had the correct length but only
514/834 equal outside fields. The seven-unit shared model gets both
the overlapping loads and the value-call displacement at +0x111.
This is sufficient build context. The original partition remains unknown.

Two builds yield the same object hash and 841/910 raw bytes equal,
834/834 outside 19 PC32, PLT32 or GOTPCREL fields of four bytes with
addend -4. bodies.bin is the compiled body. census.json records every
operand, GOT binding, helper comparison and both hashes. The 68 LSDA
bytes agree. Check CIE and FDE bytes outside personality, CIE delta,
initial PC and LSDA pointer fields, with a separate personality check.

The compiled symbols distinguish pair destruction at 0x372d2b0 and
0x372d39f from bare Proposal destruction at 0x372d377. Both targets
span 219 bytes and have the same ordered operand destinations, three
references to 0x64df4a0 followed by 0x3908d80. Each matches 203/203
outside fields against its own model and just 52/203 against the other.
All six wrong call substitutions pass masking and fail binding. The
checker also rejects truncation, extension, a one-byte shift and a
low-bit flip at every offset.

Seven helpers qualify separately. Growth is 88 versus 100 bytes.
Collection has equal length 562 but only 361 raw bytes in common.
Next isolate its ordering and sort specialization. No helper or twin
credit. Nested bindings, data, vtables, original type identity and
whole-ELF identity stay open. No gate change.

## Reproduce

Run at repository root on Linux x86-64 with rustc 1.95.0 (59807616e,
LLVM 22.1.2), Python 3.12.3, Capstone 5.0.7, pyelftools 0.33 and
binutils 2.42. The source packet pins Cargo.lock and selects offline
release ThinLTO, seven codegen units, overflow checks and v0 symbols.
Use fresh output directories. Static analysis only. Neither reader
nor captured program executes.

```sh
s=research/work-items/RE-001-node115-foundation-json-signer-proposal
p=research/work-items/RE-001-foundation-proposal-object-372d060
(cd "$s" && sha256sum --quiet -c MANIFEST.sha256)
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
for i in 1 2; do bash "$s/build.sh" "work/iter21/p$i"; done
python3 -B "$p/check.py" work/iter21/p1 work/iter21/p2 >work/iter21/preplay
cmp "$p/offline.log" work/iter21/preplay
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

Initial generation adds --write to check.py and --register to census.py.

# RE-001 #3906 · Spot level MessagePack map and the sign of its key

Foundation. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference df04e8870d with MIT types from RE-008-alt-oracle-hip3-template.
Static comparison of one L1Map visitor. No target or candidate execution.

## Evidence

The single ELF VA range [0x373fab0, 0x373ff9e) is a complete FDE.
0x2fd7260 references Books at 0x2fd8638 and spot_books at 0x2fda9c7.
Replay checks the calls from there through 0x2f72ba0, 0x38aa820,
0x325b610, 0x2f60ee0 and 0x326f4a0 into 0x32be700. The latter calls
this visitor at 0x32be835. The value reader at 0x30cd250, collector
at 0x3cb3d30 and drop paths support a spot level map. The capacity
limit 0x1e1e at +0x1f agrees with floor(1 MiB / 136). Zero count
branches at +0x32, exhausted input at +0xef, key failure at +0x18b
and a duplicate at +0x395. A checked 24-byte error record at
0x64622f0 has a relocated pointer to 0x7930c4, length 27 and a last
word of 37. The duplicate key text is at 0x79dce8.

## Key inference

The indirect call at +0x171 uses slot 0x64e2578, resolving to
0x33ed210. The code at 0x33ed2bf rejects zero before byte swapping
and sign extending a 32-bit input. It stores the result and jumps to
the tag-9 return at 0x33ed4c6. A 64-bit path at 0x33ed465 tests for
zero, swaps the bytes and preserves the full bits. Another swaps
first and rejects a signed result less than or equal to zero at
0x33ed4c0. Together these are consistent with decoding nonzero signed
64-bit integers and range checking an unsigned input. This is a wire
interpretation. It establishes no rule on tradable prices.

The unsigned control has identical unlinked visitor bytes. It refers
to the unsigned number reader (862 bytes) whose signed input path
rejects negative numbers. The signed model's reader is 851 bytes
against 865 in the target. Neither reader qualifies for credit.
The signed model uses a transparent Price and a standalone library
reader to keep the numeric call indirect. control.sh restores the
unsigned model without that standalone consumer. The earlier derived
Px model called deserialize_newtype_struct and produced 1151 bytes.
The plain NonZeroU64 key produced 1261 with direct growth. The
signed transparent key alone produced 1261 with a direct numeric call.

## Implementation and comparison

The Rust harness uses the visitor and paired market consumers of
RE-001-node115-foundation-json-level-rows. Two clean builds agree on
one post-ThinLTO STT_FUNC with 1188/1262 bytes raw, 1186/1186 outside
19 four-byte PC32, PLT32 or GOTPCREL fields with addend -4. Zero fully
raw matches. bodies.bin retains the unlinked bytes. census.json has
hashes, raw differences, field locations, destinations, helper checks
and exception data. offline.log records both comparisons and controls.
Replay checks CFI excluding the personality, CIE reference, starting VA
and LSDA address fields, with associated records, personality slot and
LSDA checked separately. It checks the memcpy import and resume PLT.
Redirecting pending-row drop to either vector cleanup passes masking
but fails destination checks. Each operand mutation is rejected.
Shifted and opcode-corrupt bodies fail comparison.

## Reproduce

From the repository root on Linux x86-64, rustc 1.95.0 (59807616e,
LLVM 22.1.2), Python 3.12.3, Capstone 5.0.7, pyelftools 0.33 and GNU
c++filt 2.42. Use fresh directories. build.sh selects locked offline
release ThinLTO, overflow checks, v0 symbols, 16 codegen units and five
jobs.

```sh
p=research/work-items/RE-001-node115-foundation-spot-level-map
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/signed19-1
bash "$p/build.sh" work/signed19-2
bash "$p/control.sh"
python3 -B "$p/replay.py" work/signed19-1 work/signed19-2 \
  --control work/price-unsigned-control/out >work/checkprice19.log
cmp "$p/offline.log" work/checkprice19.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
```

## Remaining gaps

The collector, Vec drop, tuple and vector cleanup and duplicate error
constructor qualify outside their own fields. The value reader (7016
vs 7014), numeric reader and growth (88 vs 100) remain open. No helper,
JSON visitor, sequence visitor or twin credit. The original type names,
transitive calls, data, vtables, full unwind graph and identity remain
open. Next resolve the two-byte value reader discrepancy. No gate change.

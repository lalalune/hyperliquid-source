# RE-006 #3915 · Priority scan into the preparation slot

Orderbook, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 6b633bb69b355dd392cc81e539216e580895d71f.

## Evidence

Change types: non-ui

Proof of change: Book::prepare previously required an arbitrary image from
a callback. Book::prepare_checked now reads the same registry state used
for asset checks, scans the original rows and mutates just the native
fields of the shared slot. The independent Rust projection in
src/node115-order-group-admission/src/conversion/priority.rs uses raw
records. Compare the separate action-wire delay projection for typed
actions. No crate dependencies added.

Observed ELF VAs in offline.log (text offset VA minus 4096). 0x59316bc
copies 64 bytes starting at state+0x43c8. 0x5931708 gates the bid on mode
3 and 0x5931737 calls the entire 0x3bf0630..0x3bf09b3 FDE with both
ends of the 56-byte span. Zero bid stops on a non-(2,0) pair and chooses
config+40. Positive bid stops on kind 3, checks kind and TIF before asset,
then rejects mixed types only after the scan. The reciprocal multiply at
0x3bf06d4 computes division by ten after subtracting 100000000, a multiple
of ten. The low two residues reject. The delay calculation uses config
+0/+32/+40/+48. The error exit stores a word only, success also stores
the binary64 at +8. At 0x593192c the caller forwards 112 bytes on
failure. Success enters conversion with a separate +54 sentinel and
the same rsp+64 destination. Inactive bytes are synthetic markers.

Test results: From repository root run
`bash research/work-items/RE-010-node115-order-group-admission/priority-slot/check.sh`.
Both profiles passed 23 tests and 2484 cases each. The existing offline
instruction model follows the caller through the direct call to the
success continuation or end of failure copies. The only injected data
inside this path are initialized slot markers before the call. The
existing probes.py handles scalar UNORD. Each helper image matches in
full, including 1110 failures. The remaining Rust batch output and heap
call count use previously recovered branches and the prepared-storage
fixture with successful cost checks. This latter comparison is a
projection, outside the instruction trace. Truncating the first scan
at conversion's terminator changes 2022 images. Leaking the bid changes
759. Assumes finite nonnegative config values and valid slice lengths.
Out-of-domain synthetic tags test branch behavior only.

Runtime logs: offline.log includes target bytes, toolchain, source hashes,
builds, disassembly and controls. body.json retains compiler-only hex
from two equal rustc -O builds. Raw mismatch 398 versus 899 bytes,
including different return ABI and unresolved constant references.
No masks, placement, runtime execution, registry or gate claim.
Next trace the outer consumer's empty, spot and perpetual routing.

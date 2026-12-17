# RE-005 #3917 bridge withdrawal conversion split

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 3db5fcf35759112f8db4c6faa35d30715c0bd987. Independent Rust in
src/node115-bridge-request-abi/src/tracker.rs.

## Reproduce

From repository root run
`bash research/work-items/RE-005-node115-bridge-request-abi-layout/withdrawal-conversion-split/run.sh`.
Versions, options, source hashes and FDE hashes appear in offline.log.
Checkout prefixes and trailing spaces removed. Static only, synthetic data.

## Evidence

Change types: non-ui
Test results: 19 debug and 19 release tests passed. Each rustc probe matched 2,346,390 bytes over 5,046 records. Also reran sibling withdrawal-tracked-wrapper/run.sh with 12,300 cases passing per level.
Proof of change: Previously the callback swallowed both conversion and recovery. The new process_converted_withdrawal separates their effects after the existing guard and encoder, retaining subsequent reply, membership and tracker processing.
Runtime logs: [offline.log](offline.log)

ELF VAs. The direct call at 0x44d734e reaches 0x46e1cb0. The probe
extracts store spans from its two exits and cross-checks loads in the
caller. Byte one routes +8..+31 through 0x4303490, whose RAX goes
to the same slot as the recovery error. All other byte values route
+1..+32 alongside the saved R8+16..+87 to the indirect call.
`readelf -rW artifacts/node/115/hl-node | grep 64e0ad8` gives
R_X86_64_RELATIVE addend 1536a90. The logical first reply on conversion
failure is synthetic. Only word 0x7e and the eight bytes at output+8
are written on either failure. No unused native bytes are required.

## Comparison and limits

Six scenarios each vary every bit of the 33-byte snapshot and 72-byte
auxiliary independently plus a baseline. Compare encoder bytes per parent
packet, error image, recovery arguments, subsequent call flag and full
output including poison. Empty tracker checks miss and nonmutation.
Noncanonical tags test the branch only. Truthiness and both displaced
payloads fail. The last error word is a fixture token. Actual allocation,
hashing, error conversion internals and recovery remain opaque. No native
execution, masks, compiled identity, registration or gate. Next resolve
the 0x46e1df0 split and its relative error table.

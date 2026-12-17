# RE-005 #3912 proposal end time

Action-wire, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base a9b8bf778d7728ff2b9dae6e297682a410db9993. Static only.

## Reproduce

From root run `bash research/work-items/RE-005-node115-action-named-wire/proposal-end/test.sh`.
tests.log records versions and offline Cargo checks with working directory
removed. target.log includes Capstone version, resolved slots, exclusive
ELF VA FDE limits, body hashes, table and format bytes. Recreate end.asm

```bash
for range in 226cf70:226d01c 227e5c0:227e711 162a760:162a996 1628bc0:1628dcf; do
  objdump -d -Mintel --start-address=0x${range%:*} --stop-address=0x${range#*:} artifacts/node/115/hl-node | sed 's/ <.*//;s/[[:space:]]*$//'
done
```

## Evidence

See proposal-record disassembly. 0x241d528 selects +88 and 0x241d584
passes four-byte Time (0x459f78), bypassing the ten-byte extension test.
0x226cfb1 enters 0x227e5c0. The calls at 0x227e619 and 0x227e649 use
slots 0x64e1158 and 0x64e1160, separated by the 0x54 character write.
0x1628bd3 extracts year by signed shift 13. The next shifts and mask
index 0x46bfcb with bits 3..12. Adding the correction byte yields
month in high bits and day in bits 1..5. Rust independently subtracts
month lengths. Bit 3 selects the common-year path.

The clock uses +92 seconds and +96 nanos. 0x162a789 compares against
one billion and SBB increments displayed seconds when carry is clear for an extra
second. Residual zero skips the fraction. Rotated products at 0x162a8dd
and 0x162a8ef select million and thousand divisibility. Format descriptors
at 0x46c7a4, +10, +20 specify widths 3, 6, 9. At 0x227e668 the string
writer returns 2 on success or two error words forwarded at 0x227e68b.

## Implementation and comparison

Previously the end callback required external wire bytes. ProposalEnd
in src/node115-governance-codec/src/proposal.rs now accepts three words
and supplies that value. Cargo.lock unchanged. The pair probe models
reserve and copy. Capstone supplies IMUL and ROR operands, with dead
flags before subsequent branches. SHR BL at 0x1628d77 precedes AND.
The probe models character writes, decimal formatting from the selected
descriptor and deallocation. It follows both actual date and clock
formatter bodies through the parent with null-root votes.

## Results and limitations

In each profile 731/731 date substrings, 60/60 complete parent wires
and 60/60 failed end prefixes matched. The probe checks error words
and stops after the third string call on injected failure. Three changed
separator immediates altered output. Six rejected inputs document Rust
limits only. Four-digit years include zero. Negative and extended years,
calendar flag consistency, invalid target state, formatting panic paths,
allocator behavior and native ABI remain open. No target execution,
compiled comparison, masks, registration or gate requested. Next trace
the signed year descriptor at 0x459860 and its string header transition.

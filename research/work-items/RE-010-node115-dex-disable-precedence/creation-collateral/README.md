# RE-010 #3920 RegisterAsset after stake and collateral admission

Component dex-registry, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Initial base 4c8a69f8e1cf048999fcf0dd8b3ec53d1bc1ea48.

## Evidence

Change types: non-ui

Runtime logs: [offline.log](offline.log). From root run
`bash research/work-items/RE-010-node115-dex-disable-precedence/creation-collateral/replay.sh`.
Static only. Tool versions, digest, FDE extents, raw selected ELF VA
instructions and RELATIVE slots are in the log. Cargo locked offline,
debug and release, rustc -O differential harness.

Proof of change: At 0x2c46bb4 the caller pairs exchange +0x3ac0 with
+0x7c0. The sentinel path carries the rechecked PDI to 0x2c46d65.
Otherwise 0x2c46d22 calls 0x4469de0 via 0x64e7c28. The first vector
length at +16 exceeding 1999 yields 0xf0 ("too many perp DEXs", 16
literal bytes plus 0x7358). Only then does the second vector enter
0x446b170 via 0x64e7c58 with the saved deployer at argument +0x6c.
See [earlier scan](../registration-owner/README.md) for the same
owner predicate. Reuse it independently of the pre-stake read.

Argument +0x28 (inferred full-name byte length) above 100 yields
0x158. Unsigned +0x30 outside [0, *(exchange+0xb8)) yields 0xfa.
Low bit +0x4d checks exchange +0xb9a == 3 (0x91) before nonzero
index (0x101). At 0x446a1f0 the qword search over the result of
0x3d71740 requires equality. Exhaustion constructs "Collateral asset
not supported" from 0x7d22c3 and 0x7d22d1 (0xf0). This supports the
collateral interpretation. The Rust API accepts the collected slice.

Test results: Base lacks CreationInputs. Integration tests join route,
class, stake and live recheck including a changed owner. Static branch
projection agrees on 15360/15360 synthetic combinations including
multibyte names and malformed counts. Codes 1/2/3 distinguish capacity,
owner and membership errors, 0 means continue. Relaxing capacity,
tightening length, permitting equality for the index, testing all flag
bits and searching only the first element change 3840/960/576/180/324
cases. No target execution, compiled comparison, masks, placement or
gate claim. Allocation, record layout, collection internals and later
insertion remain open. Next resolve the 0x446a224 name validator.
Replay base after OI-cap integration is 249842554c5cb6020661f3f783bd1fd110729f25.

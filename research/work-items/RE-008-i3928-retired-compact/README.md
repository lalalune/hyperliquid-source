# Which two-field staking row does the sequence writer emit?

RE-008 #3928, staking. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At +938 the sequence collector at 0x52e9950 calls 0x5612de0.
The callee selects a map header at +51 or array header at +101.
The named path supplies validator (0x92a640, length 9) before
last_epoch_round (0x454310, length 16). Both key calls reach
0x57cf860. The first value goes through the Address newtype
at 0x52f7bf0, the second through write_uint at 0x57d00b0.
These keys agree with the [pretty JSON row](../RE-008-staking-retired-json-3c39420/).

The [probe](probe.rs) adapts the repository's MIT [staking rows](../RE-008-i3928-staking-rows-rmp/src/lib.rs)
and reuses the same hex helper and build profile. A 332-byte
Withdrawal is a competing layout. Its user and wei lengths differ
at +132 and +206 even outside relocations. The new window covers
only the retired signer writer, leaving the caller and address
encoder outside the claim. Next trace how the sequence is populated.

Run python3 research/work-items/RE-008-i3928-retired-compact/verify.py
from the root with Rust 1.95.0 and the Linux x86-64 target. The
offline rlib rebuild checks nine placements and 332 mutations.
[Records](records.json) show 301/332 raw and 296/296 fixed bytes
equal. No node code runs.

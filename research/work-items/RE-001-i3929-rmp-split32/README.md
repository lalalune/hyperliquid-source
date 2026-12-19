# rmp-serde collect_seq with a 32-byte first field

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / vendored-crates.

Run `python3 research/work-items/RE-001-i3929-rmp-split32/verify.py`
from the root with Capstone and Rust 1.95.0 including the Linux target.
Use --emit to regenerate. Build a temporary copy of the
[p20 joined harness](../RE-002-node115-vendored-p20-rmp-containers/)
offline with 12 codegen units and rmp-serde 1.3.0. Adjust the
plain-map models to include four-word and sixteen-byte records.
Two emitted instances share the same body and relocation structure
after removing build hashes. Original field types remain unknown.

The [finished withdrawal field](../RE-011-node115-bridge-identity-batch-12/)
computes a 48-byte stride and calls 0x52d9e60 at 0x5b68609.
Both small-map paths form the second pointer at +32. The p20 control
at 0x52d1910 uses +24, failing at +488 and +504. Check tuple helpers
0x5324d90 and 0x531f7e0, allocator slots, the overflow location at
rmp-serde/src/encode.rs 525:17 and all other destinations. Only
the collector counts.

1552/1629 raw, 1541/1541 fixed. Test a bit flip at every position
against fixed comparison and all 22 placements.

# What follows the deployGasAuction ledger tag?

RE-010 #3919, exchange. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x53d2ff0 the LedgerDelta dispatcher loads LedgerDelta,
DeployGasAuction, type and deployGasAuction at relative offsets
4965, 4986, 5007 and 5028. The call at +5062 targets 0x53d4870.
That function passes GasAuctionDetails and count 2 to the [tagged
serializer](../RE-005-node115-tagged-serializer-struct/) at +31.
It gives token to 0x506bee0 at +110, advances 24 bytes and passes
amount to 0x507efc0 at +151. That writer tails to 0x57cdcf0,
the [decimal string path](../RE-012-info-amount-chain-115/).

The [probe](probe.rs) reconstructs just that tagged payload.
The second variant is a compilation fixture for sharing the tagged
constructor. Its layout, decimal precision and auction behavior are
outside the claim. The alternate two-field serializer at 0x2769280
differs at fixed bytes +21 and +103. The next step is to trace the
producer that supplies the amount.

Run python3 research/work-items/RE-010-i3919-gas-auction-entry/verify.py
from the root with Rust 1.95.0 for Linux x86-64. The locked build uses
ThinLTO and inline threshold 130. [Records](records.json) check eight
placements, 277 mutations and the parent strings and lengths.
246/277 raw and 245/245 fixed bytes agree. No node code runs.

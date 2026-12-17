# RE-004 · #3913 · Reward writer on two token ledger layouts

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 42f0c1d3b. [Rust](../../../src/node115-fees/src/reward_claim.rs)
and its module declaration in src/node115-fees/src/lib.rs. Static only.

## Evidence

Change types: non-ui

Proof of change: The [original writer model](../RE-010-node115-claim-rewards-source/README.md)
walked rows in supplied order. This implementation constructs the actual
72-byte deque or tree iterator, uses the [mutable row implementation](../RE-004-node115-reward-rows/README.md),
and reproduces the complete 658-byte writer at ELF VA [0x3c17fc0,0x3c18252).
621 bytes agree directly. All 618 bytes outside ten relocations agree.
The 28-byte exception table matches at 0x2f7b4c.

Test results: [Offline log](validation.txt) includes the companion referral
selector, Linux x86-64 tool versions, crate unit tests and the writer,
lifecycle and dossier Python tests. New cases cover a missing user, a
wrapped ring, ascending tree traversal, output growth, repeat claims, dust,
exact equality, quotient overflow, saturation, and a later invalid exponent
after a successful earlier write.

Runtime logs: [records.json](records.json) preserves the raw target body,
FDE, symbol, both digests, raw differences, compiler relocations and
relative slots. [rebuilt.hex](rebuilt.hex) is the original unlinked Rust
symbol. Two fresh writer objects were identical. Each of 658 one-bit
changes failed comparison or destination validation.

## Observations

The handler calls via 0x64e7a18 at 0x54e3076. The writer looks up the user
at tracker +0xb0 via 0x4717930. At 0x3c18005 it selects the storage at
row +0xa0. The loop calls 0x4506370 at 0x3c180f3. Zero pending balances
at +8 skip both pricing calls. Missing user and all-zero rows give 0xaa.
Nonzero balances select 0xab unless the vector contains a qualifying row.
The call through 0x64e7168 resolves to 0x3c49360. The call at 0x3c18130
passes 100,000,000, token, denominator, zero and the pricing context to
0x4217e60. The unsigned comparison and fit bit gate the pending clear at
0x3c18147. The [claim path study](../RE-010-claim-rewards-path-115/README.md)
supports the decimal arithmetic and tag interpretations.

Claimed at +16 saturates on carry after reporting via 0x64e4ea8 with
Location l1/src/qtys/mod.rs:835:1. Vector growth uses 0x64e64d8.
Each result holds the key and original amount. Nonempty output sets
0x1a2. Both deallocation sites use 0x64df4a0. The cleanup path resumes
unwinding via 0x63f0a50.

## Build and limits

Run from the root with the locked allocator packages available locally.

```sh
p=research/work-items/RE-004-node115-reward-writer
python3 "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-fees/Cargo.toml
python3 -m unittest tests.test_re010_claim_rewards_115 tests.test_fee_trial_referral_rewards_115 tests.test_fees_closure_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3c17fc0 --stop-address=0x3c18252 artifacts/node/115/hl-node
```

The verifier reuses the [scaling probe's locked allocator](../RE-004-node115-owned-fee-scaling/Cargo.toml).
It compiles probe.rs as a library with Rust 1.95.0, LLVM 22.1.2, edition
2021, optimization level 3, checked overflow and 16 codegen units. A
655-byte ThinLTO executable experiment emitted direct calls at three
indirect sites. The library probe preserves those calls. Wrapping the
iterator also reproduced the transfer from dil to dl after the tree count
branch. Only four-byte PC32, PLT32 and GOTPCREL fields with addend −4 are
masked. All linked destinations are checked.

The HashMap lookup, projected pricing metadata, diagnostic backend and
source coordinates differ. The writer probe calls a private next_token
forwarder that delegates to the public iterator. The target calls the
iterator directly. This proves the writer body outside relocation fields,
leaving that call edge, the pricing and allocator helpers, unwind personality,
and downstream settlement open. No component gate changes.

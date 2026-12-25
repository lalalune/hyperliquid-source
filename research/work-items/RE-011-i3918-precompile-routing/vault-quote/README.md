# RE-011 #3918 | Vault lending quote

Component evm, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7364a206a2d872461bf88a067e802032a7f93de9 left the account
quote to a callback. This resolves the calculation given lookup results.

## Reproduce

From repository root on Linux with cached Cargo dependencies

~~~sh
q=research/work-items/RE-011-i3918-precompile-routing/vault-quote
bash "$q/replay.sh" >work/quote.log && diff -u "$q/offline.log" work/quote.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

Change types: non-ui
Proof of change: src/evm/src/address_reads.rs exports vault_quote.rs implementing the resolved paths of 0x3694920.
Test results: 6/6 integration tests each in dev and release. Both opt levels passed 10162/10162 arithmetic cases and rejected corruption of the first expectation.
Runtime logs: offline.log records versions, source and lock hashes, raw ELF bytes, FDEs, relocation and offline results. No captured execution.

ELF VAs (text file offset VA minus 4096). At 0x44a9687
key and flag are both zero. The caller ignores odd statuses.
In [0x3694920,0x3694ba9) a reserve miss stores 01 09 before
position lookup. On hit, the boolean flag XOR one selects an
index at +0x58 with stride 32 and scaled amount at +8 with stride
16 relative to their values. A missing position yields success zero.
The unsigned product is divided by 10^14 via slot 0x64dfaf8
relocated to 0x63efec0. The high divisor limb is zero, the low
exceeds u32, leaving the one or two div paths at 0x63eff39.
A set flag reconstructs the remainder and adds one with carry
if nonzero. A nonzero final upper limb yields 01 03. The 01 02
branch would require a zero multiplicand and nonzero rounded
result, impossible here. Success writes the word at +8 and tag 0.

## Limits

Names inferred from the existing 0x0811 layout. That read floors
both sides and clears an overflowing pair. This helper has distinct
rounding and failure semantics. vectors.py models the observed limb
operations with Capstone checks and a fixed seed. It is a static
comparison, with no compiled byte comparison, masks or registration.
Collection helpers 0x4556410 and 0x455b7b0 remain outside this
claim. No full gate. Next connect the zero-key rows to account valuation.

# RE-004 · #3913 · Referral eligibility over two token ledger layouts

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Original base 147753e58. Matched revision based on 42f0c1d3b. Independent Rust in
[src/node115-fees](../../../src/node115-fees/src/referral_volume.rs).

## Evidence

Change types: non-ui

Proof of change: The lifecycle model previously folded a logical map.
This selector also covers a wrapped deque and the returning overflow branch.
The frame at ELF VA `[0x3c17390,0x3c17590)` has **512 bytes**.
The original 496-byte candidate remains in [records.json](records.json).
The revised [Rust body](rebuilt.hex) has **512 bytes** with 497 raw
equal and all 496 bytes outside four RELA operands equal. The iterator
wrapper emits the same setne sil and mov dl,sil as the target.

Test results: The [new log](../RE-004-node115-reward-writer/validation.txt)
covers the complete match and 512 rejected byte changes. The earlier
[validation.txt](validation.txt) records the local toolchain,
two independent builds, three Rust tests and four Python controls.
The Rust tests exercise a missing user, the presence guard, empty ledgers,
a tree with 35 keys, both slices of a wrapped deque, carries and the
three adjacent totals at the cutoff. Only reconstructed code executes.

Runtime logs: [matched.json](matched.json) records the new comparison,
symbol, source hash, raw differences and destinations. PC32, PLT32 and
GOTPCREL operands are four bytes each with addend −4. The verifier
checks the target destinations separately and retains the old short
body as a negative control. [records.json](records.json) preserves the
two original unmodified bodies,
their digests, object relocations and the unaligned raw difference offsets.
The offline check rejects one bit change at each of the 208 positions
from the deque loop through the return.

## Target observations

The five indirect calls at 0x3c15db3, 0x3c16224, 0x3c168af, 0x3c169af
and 0x3c16ebc all resolve through slot 0x64e6da8. The selector calls
0x4716f00 with tracker +0xb0. A null result or byte +0xc4 unequal to
one returns positive zero. Negating the word at +0xa0 selects the
tree on signed overflow. The tree path takes a root, height and count
at +0xa8, +0xb0 and +0xb8 and calls 0x37c6220. See the separate
[tree node study](../RE-010-node115-referral-code-source/volume-tree/README.md).
The other path constructs two slices of 56-byte pairs. At 0x3c174cf
the second slice replaces the exhausted first one. Each pair exposes
its value at +8. Both paths add the first value word at 0x3c1751d.

Carry reaches the reporter through 0x64e4ea8 with kind zero and
`l1/src/qtys/impl_ntl.rs:682:1` at 0x646e990. The subsequent add and
conditional move saturate the accumulator. At 0x3c17560 the unsigned
comparison of the sum shifted right by eight against 0x9502f8 admits
totals below 2,500,000,000. Only this path reads the rate at +0x88.

## Comparison limits and replay

The 8-byte key and 48-byte value are layout inferences. The unread
fields, user map implementation, ledger conversion policy, helper bodies,
diagnostic text and unwind equivalence remain unresolved. The probe uses
16 codegen units and an experimental LLVM import limit of 40 to keep the
tree iterator call out of line. Neither setting establishes build provenance.
The tree call now goes through `tree_next`, a private forwarder to the public
iterator shared with the [staking differences](../RE-004-node115-stake-delta/README.md).
The target calls 0x37c6220 directly. The 496 compared bytes are unchanged.

## Historical mismatch at 42f0c1d3b

At +0x5a the target emits `setne sil` and later `mov dl,sil`. The first Rust build emits
`setne dl`. This costs four bytes before the deque setup and changes
loop alignment by another twelve. Target +0x79..+0x11e agrees with
Rust +0x75..+0x11a. From target +0x130 and Rust +0x120 through return,
196 bytes agree directly. The three remaining disp32 operands are checked
against the tree iterator, diagnostic location and reporter slot separately.
No alignment adjustment enters the raw comparison. To rebuild the earlier negative, run the original verifier at 42f0c1d3b.
The revised comparison covers the full FDE in place. The next open
question is identity of the lookup and reporter edges.

## Current replay

```sh
p=research/work-items/RE-004-node115-referral-volume
python3 "$p/verify.py"
cargo +1.95.0 test --locked --offline --manifest-path src/node115-fees/Cargo.toml referral_volume -- --test-threads=1
python3 -m unittest tests.test_fee_trial_referral_rewards_115 tests.test_fees_closure_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3c17390 --stop-address=0x3c17590 artifacts/node/115/hl-node
```

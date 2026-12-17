# RE-010 · Token and pair freeze checks

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The question is whether the first shared admission check and its spot
pair helper admit complete comparisons, including sorted iteration,
the market and token paths and short-circuiting on a frozen first token.

## Observations

The two table loads at 0x2c204be and 0x2c20502 use 0x60a730. Five
signed entries point to 0x2c20320, 0x2c20518, 0x2c20572, 0x2c20320 and
0x2c20320. The first distinct path selects inner market word 1. At
0x2c20540 a 20-byte user copy and the pair index go through slot
0x64e7a88 to 0x3c48920. That routine reads the first two words of a
32-byte pair and skips the second token on a hit. The token path at
0x2c20572 checks the index against exchange +0xb8, then uses a stride of
0x158 from the pointer at +0xb0. Mode 1 at row +0x10 enables membership
in the tree at +0x18. The member comparison consumes 20 bytes. A hit
returns 0x16e and exhaustion returns 0x1a2.

The linked panic locations identify spot_meta.rs at 119:33 for a token
and 590:25 for a pair. The other unwrap in the gate has the standard
B-tree navigation location at 534:47. The oracle stops at the checked
panic destinations. It models memcmp and uses synthetic coherent leaf
and internal-node layouts. Unwind behavior, malformed native pointers,
concurrent updates and allocation are outside the replay.

## Comparison

[The previous build](../../RE-010-node115-dispatch-admission/README.md)
emitted 953 bytes for the gate. Its 529-byte helper differed at 39 bytes
outside relocations. The verifier recompiles that source first. The new
[gate](main.rs) projects the discriminant and payload separately and
imports [the pair routine](boundary.rs) through a separate crate. The
same helper is also compiled as a root. The zero-sized Cell models a
possible interior mutation for code generation. Its presence in the
original Rust type is unknown. The explicit GVN and ThinLTO passes are a
reconstruction experiment. They cannot identify the original flags.

| FDE, end exclusive | Previous size | New size | Raw equal | Equal outside operands |
| --- | ---: | ---: | ---: | ---: |
| 0x2c202b0..0x2c206ab | 953 | 1,019 | 987 | 987 / 987 |
| 0x3c48920..0x3c48b31 | 529 | 529 | 505 | 505 / 505 |

Only the 14 ELF PC32, GOTPCRELX and REX_GOTPCRELX four-byte fields
are masked. [The records](records.json) retain the offsets and linked
destinations. The verifier checks the full FDEs, instruction boundaries,
table, relative slots, memcmp import and panic locations. All 1,548 code
bytes and 20 table bytes have single-byte controls. Forced changes to
relocation fields are caught by the linked-destination check.

## Evidence

Change types: non-ui

Test results: Based on `f0d7c9f8f7` with the earlier probes repeated in the
same worktree. [Offline output](tests.log) includes the 265 debug and
265 release tests, plus Clippy with warnings denied on action-dispatch.
The new Rust test exercises the existing implementation in
`src/action-dispatch/src/checks.rs`. The 2,176 [cases](vectors.tsv)
include 916 successes, 180 freezes, 360 pair and 720 token index faults.
The Rust test distinguishes the two invalid index paths by fixture length.

Proof of change: The [baseline](before.log) includes the three
[SystemBole entries](../../RE-010-node115-system-bole-layout/README.md)
already registered upstream. The [updated audit](after.log) advances
from 99 to 100 of the original 105 dispatch FDEs, including 90 of 92
central wrappers. Of the two new windows, only the gate belongs to
the original set. The pair helper is outside this denominator.
Five intervals still lack a qualifying build. Whole-handler identity
and the component identity gate remain open.

## Registry replay

At `f3fffd4d5f` the [independent gate build](../../RE-010-node115-admission-freeze/README.md)
and three [arm 56 bodies](../../RE-010-node115-system-bole-layout/README.md)
were already registered. The new pair entry adds exactly 529 bytes.
The [cross-check](../../../../tests/test_action_dispatch_freeze_and_transfers_115.py)
compares those four independently compiled sections byte for byte,
including the zeroed object operands. All four agree. In the gate, four
references have matching locations and widths but differ in whether
the linker can relax them (GOTPCREL versus GOTPCRELX). The cross-check
also verifies the two remaining wrapper residuals without counting them.

The registry was split into shards in `7df1729940`. Replaying all three
probes with the new loader reproduces the same records and compiled
sections. The integrated audit still reproduces [after.log](after.log).
See [cross-check output](registry.log). The loader hash in
[inputs.sha256](inputs.sha256) refers to this replay.

Runtime logs: [Comparison and interpreted replay](comparison.log).
No captured executable, private key or network transaction was used.

```sh
p=research/work-items/RE-010-node115-dispatch-admission/freeze
sha256sum -c "$p/inputs.sha256"
python3 -B "$p/verify.py"
python3 -B -m unittest -v tests.test_action_dispatch_freeze_and_transfers_115
python3 -B research/work-items/RE-010-node115-dispatch-integration/audit.py
cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test freeze_admission
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

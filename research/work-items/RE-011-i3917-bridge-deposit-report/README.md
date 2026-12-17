# RE-011 · #3917 · Finished deposit report lookup

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `5138039666`. One new bridge FDE, five existing helper windows
reattributed. All coordinates below are ELF virtual addresses.

## Observations

In the deposit handler `0x44d6400..0x44d667c`, a hit in the finished
map at +0x160 takes the path through `0x44d654e`. It copies a 64-byte
event and 32-byte report to the stack and calls `0x3f0e280` at
`0x44d65ad` with the tracker at +0x18. A false result branches to
`0x44d666d` and returns word 0x2e. The true path calls `0x3f0e670`
at `0x44d65d7`. The unfinished path reaches that same callee at
`0x44d660b` without testing report membership.

The lookup reads a second +0x18 offset within the tracker. On a
flat hit, `0x3f0e315..0x3f0e33c` wraps the index and selects
`base + 136 * index + 104`. On a tree hit the address is
`node + 72 * slot + 752`. Both point at the report map. Each level
can independently take the tree or deque path.

## Reconstruction and comparison

[probe.rs](probe.rs) models the two nested maps with the existing
`bridge::small_map::SmallMap` and `DepositVotePayload`. It adapts the
key layout of [batch 25](../RE-011-node115-bridge-identity-batch-25/).
The existing [logical tracker](../../../src/bridge/src/deposit_votes.rs)
uses ordered trees. This probe tests the native representation separately.
The decision and voter contents do not enter the membership test.
Only the occupied sizes of the voter pair and the prefix of the tracker
are needed here. Policy semantics and the original Rust names remain inferred.

| FDE start | Role | Raw equal | Equal outside RELA |
| --- | --- | ---: | ---: |
| 0x3f0e280 | bridge lookup | 233/247 | 231/231 |
| 0x35beca0 | alloc event tree | 372/376 | 372/372 |
| 0x45541a0 | alloc report deque | 792/812 | 792/792 |
| 0x45544d0 | alloc event deque | 299/311 | 299/299 |
| 0x35be980 | alloc report tree | 268/272 | 268/268 |
| 0x4544f20 | core event slice | 432/440 | 432/432 |

All six are relocation-qualified, zero raw-equal and zero unmatched.
The five dependencies (2,211 B) already had registry rows. Their IDs
are retained. The slice now builds directly in place of sibling evidence.
The two report helpers are shared with withdrawal terms in
[batch 16](../RE-011-node115-bridge-identity-batch-16/). Their old
resolved memcmp operands receive no credit here. Net change against
the base is +247 compared bytes globally and −1,964 first-party bridge bytes.

[verify.py](verify.py) checks complete decoded FDE extents and follows
the actual source symbols, including both calls to the same slice search.
[records.json](records.json) preserves raw differences and the exact six
PLT32 and ten GOTPCREL fields, four bytes each with addend −4. All ten
imports resolve to `memcmp` through the GLOB_DAT at `0x64dfb50`. The verifier
uses the observed destinations only for checking. [bodies.bin](bodies.bin)
contains unlinked compiler output. The import instruction limit of 40
models the inlining context. A trial with an unrestricted u8 event tag
matched the parent but produced 360 and 300 bytes for the outer searches
instead of 376 and 311. The six-variant tag reproduces both.

## Evidence

Run from the repository root with Python 3.12 and Rust 1.95.0 on Linux x86-64.

```sh
p=research/work-items/RE-011-i3917-bridge-deposit-report
python3 -B "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml" --target-dir work/test-report
cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

records.json stores symbol names with the path-dependent legacy hash
replaced by a fixed token, so the check passes from any checkout path.

[Offline log](offline.log) covers two fresh release builds with isolated
Cargo homes, 2,458 byte flips, 16 omissions, 16 destination redirects,
both overlap checks, two probe tests and 138 bridge tests. The initial
`--write --before` command requires the base registry. Default verification
checks the registered result. No captured code executed.
The next question is how the wrapper at `0x3f0e670` handles a successful
decision. Whole-component identity and the denominator remain open.

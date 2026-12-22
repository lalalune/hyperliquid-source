# RE-008 #3926 · Secondary broadcaster admission and vote recheck

Can a batch admitted solely by the second broadcaster set still be voted on after the address leaves that set?

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reviewed bf0aa906413e5f939677e90712503e713629347f and tested on main
fb70a31a1abb64d7b659372828a5ff54f225d06f. The consensus crate and trace packet were unchanged between them.

The supplied lalalune #3926 consensus acceptance task remains valid. The repository associates #3926 with RE-008-node115-consensus-multistep-trace, whose nine traces supersede the issue's missing-trace observation. That packet explicitly excludes the second set. On base, src/node115-consensus/src/voting/add_tx.rs stops at primary membership and voting.rs calls the same incomplete predicate. RE-001-node115-mempool-two-set-admission already describes the selector. This increment implements it in the actual Rust admission and voting paths and checks the consequences of a membership change on one pending block. No live issue lookup was available.

## Replay from repository root

```sh
(cd research/work-items/RE-008-node115-i3926-a && sha256sum -c MANIFEST.sha256)
bash research/work-items/RE-008-node115-i3926-a/replay.sh
```

Python 3.12.3, GNU patch 2.7.6, rustc 1.95.0 (59807616e), cargo 1.95.0 (f2d3ce0bd). replay.sh applies the MIT Rust change secondary.patch to a disposable copy under work/, reuses the checkout's locked dependencies and runs offline with two jobs. oracle.py uses tools/x86_115.py and the existing multistep verify.py interpreter and stubs. It checks the digest, FDE extents, two indirect call sites and relative relocation, compares fresh observations to observed.log, and supplies the new trace and selector rows to Rust. No captured binary is launched. No byte normalization or identity candidate.

## Observations and interpretation

Both add_tx at 0x2e1ad86 and vote at 0x2e081f9 call through 0x64e8688 to 0x57bbfd0..0x57bc24c. With the bypass disabled at state+0x338, primary leaf [p] and secondary leaf [p,q] at +0x318, q fails on empty actions and on [0xdc,0x86]. Two 0xdc actions yield insertion with weight 2. After registration, clearing the secondary header before J07 produces drop_error 38 and leaves voted at zero. Restoring it before J08 produces a vote at round 1 on the same block. The harness injects these configuration changes between steps. They are not derived registry transitions.

Rust retains only the immutable all-actions predicate alongside the existing fast-path summary, then tests current membership at both sites. At 0x57bc1ec the pair test truncates to 32 bits. The 0x3c adjusted selector at 0x57bc1f6 compares all 64 bits and requires byte +0x18 equal to 2. Direct helper probes check both widths, subtype neighbors, mixed lists and untouched success payload versus rejection key/hash. High tags are synthetic selector inputs only. The in-memory immediate mutations at 0x57bc200 and 0x57bc1f3 each change success 46 to rejection 38.

## Evidence

Change types: non-ui

Test results: 61 tests passed including the existing 321 steps plus J00–J08 and 21 direct selector cases. Vendored secp256k1 emits cfg warnings. Initial make doctor completed and make verify authenticated the target then failed at the pre-existing tools/elf_index.py packet digest mismatch. Full repository checks remain centralized.

Proof of change: Disabling the new branch reproduces base rejection at J05. Ignoring current secondary membership admits a vote at J07. Both mutants must fail the Rust comparison at the specified step.

Runtime logs: observed.log retains offline target rows and immediate controls. tests.log retains replay stdout including both Rust counterexamples.

The interpreter inherits the earlier packet's decoder, proposer, membership, signing, clock, allocation and event stubs and its logical effect comparison. The direct selector test bypasses decoding and weight calculation. Set population, other weight arms, authenticated end-to-end operation, persistence and full identity remain open. The patch adds fields to public structs and updates the affected local fixtures. Shared code, registries and gates are untouched.

# RE-001 #3925: upper-half vaults residual census

Target: Linux x86-64 Node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline: `a6bfec9422`. All addresses are ELF virtual addresses. Static analysis
only; independently authored audit code is MIT.

## Bounded question and result

Which historical vaults owner-ledger body/derive/decoder candidates starting at
or above `0x3800000` still lack a registered complete FDE comparison? This packet
changes only its own evidence files and regenerated catalogue inventory. It
neither edits the historical ledger nor duplicates the lower-half worker.

107 candidate FDEs total 164,456 bytes. At this snapshot, 93 FDEs (108,785 bytes)
have exact-extent registrations and 14 (55,671 bytes) have no overlapping
registration. The residuals are 6 bodies, 5 derives and 3 decoders, listed with
extent, digest and binary evidence in records.json and offline.log. Eight rows
marked uncompared in the old ledger now have exact registrations: `0x4447ba0`,
`0x4447c70`, `0x444c4b0`, `0x44a7740`, `0x44a8150`, `0x4d63610`,
`0x4d7f960`, and `0x4d800c0`. This removes 10,034 bytes from that historical
upper-half residual list without new byte credit.

Of the 93 registrations, 88 are allocated to vaults and five to foundation with
vendored-crates dependency tags. The latter are `0x401c770`, `0x408abc0`,
`0x4447ba0`, `0x47d4bf0`, `0x48257c0`; they are not first-party vaults credit.
Registration is a registry fact, not this packet's endorsement of its compiler
provenance, relocation destinations or compliance with rules (g)/(h).

The initial replay on 9ff90c2961 had 19 unregistered candidates, 60,124 bytes.
Refreshing onto a6bfec9422 removes five further candidates (4,453 bytes) from
that list, including the pretty-JSON writers described by the issue comments.
Only the refreshed snapshot is retained in records.json and offline.log.

## Method and controls

verify.py authenticates the target via the existing owner-ledger reader and
parses actual `.eh_frame` FDE extents. It rechecks each selected row's boundary
and cited calls, caller edges, Locations, keys or derive strings. `registry:`
rows have bounds and target bytes rechecked but retain their historical owner
classification. Neither those rows nor call edges prove exclusive ownership.
Each overlapping registration's target digest is independently checked against
ELF bytes. Exact registrations, partial overlaps and unequal source extents are
separate states. Adjacency does not count as overlap. No normalization is used.

160 negative controls reject extended FDEs, altered cited facts and erroneous
interval classifications. The registry snapshot retains allocation and dependency
tags and is checked before and after the run. `--current` additionally requires
current statuses to equal the retained snapshot; without it the verifier reports
drift while replaying the immutable evidence. No windows are registered here.

Two fresh temporary Cargo target directories build and test committed src/vaults
with Rust 1.95.0, offline and locked. Those tests are a regression check, not a
compiled match of the 14 residuals. Pinned call sites are the evidence tokens in
records.json, decoded again by the owner-ledger verifier. Raw output is retained.

## Replay and limitations

```
python3 -B research/work-items/RE-001-i3925-upper-residual-census/verify.py --builds --current
cd research/work-items/RE-001-i3925-upper-residual-census
sha256sum -c MANIFEST.sha256
```

This is a lower-bound census over one historical candidate list, not exhaustive
function discovery. Generic helpers, drop glue, unsettled owners and candidates
absent from that list are outside this count. Inferred body names and owners
remain inferences. Whole-component data/vtables, callee closure, all compiler
provenance and relocated identity are open. total_function_windows stays null;
identity stays false. No target execution occurred. Next bounded targets include
the 242-byte VaultSpotMode reader at `0x4515ea0` and the 755-byte user-state
writer at `0x44a7170`, each still requiring independent Rust and destination proof.

## Evidence

Change types: non-ui.
Test results: packet replay, 160 negative controls, two clean offline locked
Rust 1.95.0 vaults test builds and original owner-ledger tests pass. make reproduce
passes. See validation.md for repository failures and incomplete full-suite run.
Proof of change: eight obsolete uncompared entries are distinguished from the
14 surviving upper residuals using target FDEs and hashed registry records.
Runtime logs: offline.log, owner-ledger-test.log, reproduce.log and
repository-checks.log are offline logs; the captured target was not executed.

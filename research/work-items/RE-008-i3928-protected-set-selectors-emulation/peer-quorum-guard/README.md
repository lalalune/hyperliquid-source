# RE-008 #3928 — Can a protected owner veto a dated peer jail after quorum?

Linux x86-64 node #115, staking, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base and local harness revision `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
Independent Rust change in `src/node115-staking/src/validator_lifecycle.rs`
and `tests/protected_set_selectors_115.rs` within that crate. Existing Cargo.lock.
No external source or captured execution.

## Reproduce

From repository root, using the versions in target.log and the existing Python
x86_115 dependencies, run

```bash
set -eo pipefail
d=research/work-items/RE-008-i3928-protected-set-selectors-emulation/peer-quorum-guard
bash "$d/check.sh" | diff -u "$d/target.log" -
p=research/work-items/RE-008-i3928-register-validator-emulation-115
python3 -Bu "$p/verify.py" --check | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml
cargo test --offline --locked --release --manifest-path src/node115-staking/Cargo.toml --test protected_set_selectors_115
```

## Evidence

Change types: non-ui

Test results: On the base with only the added test, the debug command above
with `--test protected_set_selectors_115 peer_quorum` exited 101 (before.log).
After the fix 159 debug tests passed and all four focused release tests passed
(after.log, summary lines and focused output). The register-validator replay
matched its existing log before refreshing the live lifecycle source hash.

Proof of change: In target.log, ELF VAs and exact FDE ends come from the
authenticated image. The first vote (2/3) stays pending. The second (3/3)
leaves an empty tracker and one dated call. At 0x3c3c97b the voter calls
0x3c35a10 with signer in RDX and deadline in RCX. The latter pointer is
saved at 0x3c35a21, then loaded at 0x3c35f54. In between, chain 3 selects
0x64fdb90, including a 16-byte read at +8. On a matched protected profile
0x3c35ddd calls through 0x64e7f00 (RELATIVE 0x3c377b0). Zero AL branches
to the epilogue at 0x3c35fc9, skipping both jail and deadline writes.

Runtime logs: target.log records two interpreted votes and five dated helper
cases. Signer 91 belongs to owner 31 (hex bytes repeated 20 times). B contains
31 and 41, except the ordinary control uses 41 and 51. A jailed peer a1
(owner 41) or retired signer 97 belonging to 41 blocks both writes. Retirement
under 31 itself permits both. Inverting JE to JNE at 0x3c35de5 in interpreter
memory changes the peer case from a1 and the old time to 91+a1 and the median.
An initial scalar-only static fixture lost the length on the wide read and
incorrectly allowed the peer case. The replay supplies a contiguous cell.

## Implementation and comparison

The lifecycle projection now shares the self-jail owner check after draining
votes. The parent packet's chain-3 selector rows supply the Rust test with a
real B-only owner, eligible at the earlier A check. Both admitted and snapshot
vote paths reach apply_peer_vote. The Rust test exercises admitted votes.

## Results and limitations

This is a composition of two static observations. The existing vote-tracker
harness supplies chain 4, empty exemptions, round and weight stubs and records
the jail call. The lifecycle harness replays its signer and median on a separate
chain-3 state with a synthetic initialized B cell, wrapped profile ring and
existing deadline. Both use allocator and memory stand-ins. The relation to
the A/B owner sets is inferred from the parent selector evidence. No continuous
whole-action execution, compiled byte comparison, masking, full helper/data
closure, standalone JailingState equivalence, registration or gate claim.
Next compare the snapshot route with protected-owner weight filtering and
a live pending vote at the point another signer becomes jailed.

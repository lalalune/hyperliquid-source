# RE-008 #3926 · Unsigned proposal timestamp

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Independent MIT Rust in src/node115-consensus/src/voting.rs and
voting/proposal_time.rs with integration controls in tests/timeout_ingress.rs.
The initial and refreshed revisions in before.log and after.log have identical
consensus and vote packet trees. This continues 98e5c36e66 and 52996aa090.

## Evidence

Change types: non-ui

Proof of change: A present header with date zero previously produced a proposal.
It now exits after the watermark and preserves the TC. On success
`proposal_after_selection` returns `UnsignedProposal { block, time }` so callers
retain the packed time alongside the existing validation fields. The recovery
fixture uses the retained QC parent at 50.654321 ms and produces 51.654321 ms.
Genesis with clock 12.987654321 s yields 13.037654321 s.

Test results: The zero-date regression failed on the base (101) and passed
afterward. Four proposal-time unit tests and 21 integration tests passed.
Controls include a one-nanosecond change across the comparison boundary,
equal times, pre-epoch clamping, leap seconds, day rollover and saturation.
All 11 in-memory instruction edits were detected by operand checks.

Runtime logs: before.log and after.log contain offline Cargo stdout, versions,
input hashes and exit codes. Vendored unexpected cfg warnings were on stderr.
trace.log records static ELF VAs, FDE hashes, bytes, relocations and controls.
No target execution.

## Observations

In 0x2e13ea0, r13 holds state. The pointer to +0xb9c at 0x2e14363 travels
through stack +0x40 into r15 at 0x2e14c15. See ../proposal-justification
for the caller, watermark, hash test and two parent lookups. The epoch
0x616c04 or parent +0x110 feeds the zero-date exit at 0x2e14d54. The
12-byte parent is saved at stack +0x224, the clock at +0x90.

0x2e14d98 writes the clock plus 0.05 seconds to +0x7c. Slots 0x64e1018
and 0x64e1268 resolve to 0x1570f30 (addition) and 0x1567990 (Unix
milliseconds). The latter multiplies Unix seconds by 1000, adds the
fraction divided by 1000000 and selects zero for nonpositive totals.
0x2e14dbd skips the second addition only for strictly greater candidate
milliseconds. Otherwise 0x2e14dd4 overwrites +0x7c with parent plus
0.001 seconds. At 0x2e14f0b the two copies to +0x578 and +0x580 put the
full result at +0x110 relative to the +0x468 block argument.

## Interpretation and limits

The two positive constants round to 50000000 and 1000000 ns in the
subsecond path of 0x15ed960. The existing packed_add_subsecond models
0x162a9a0 and 0x16290d0 with the maximum at 0x4679d0 on overflow.
The Gregorian packed_day_number supplies the day difference. See the
RE-001-node115-foundation-utc-time and RE-001-node115-foundation-observer
packets for the corresponding helper comparisons. Valid timestamps and
coherent state are assumed apart from the tested zero sentinel. There is
no guarantee of strict increase at the maximum. No compiled comparison,
normalization, full helper closure, ABI identity or gate claim. Next trace
the remaining unsigned block fields copied before the timestamp.

## Reproduce

From repository root, use the logged stable toolchain and default test profile.
For the negative run on the initial revision, append only the zero-date case
to proposal_missing_parent_time_preserves_tc_after_watermark, then run the
first Cargo command. The original assertion was on one line before rustfmt.
On the patched tree run all commands.

```sh
d=research/work-items/RE-008-node115-hotstuff-vote-and-qc/proposal-parent-time
s=src/node115-consensus
python3 "$d/trace.py" | diff - "$d/trace.log"
cargo +stable test --locked --offline --manifest-path "$s/Cargo.toml" --test timeout_ingress proposal_missing_parent_time --quiet
cargo +stable test --locked --offline --manifest-path "$s/Cargo.toml" --lib voting::proposal_time
cargo +stable test --locked --offline --manifest-path "$s/Cargo.toml" --test timeout_ingress --test highest_qc --test vote_order --test vote_receipt --test advance_round_vectors
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

# RE-008 #3926 — which round chooses the new leader's history?

Consensus, Linux x86-64 #115, artifacts/node/115/hl-node
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Negative controls on `b1aade80443ac929e235ca9e65eeb0d67d608b9b`.
Retested on `c59a3606497bfa1c130d24527c95d3b32927dc75` plus the source
identified in after.log. Independent MIT Rust in
`src/node115-consensus/src/round_progression.rs`.

## Reproduce

Run from the repository root on Linux x86-64. Version and digest headers
precede the raw stdout in the logs. The trace reuses the digest check,
readelf FDE reader and Capstone decoder in the sibling hotstuff packet.

```sh
d=research/work-items/RE-008-node115-round-progression/highest-qc-proposer
python3 "$d/trace.py" | diff - "$d/trace.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
export CARGO_TARGET_DIR=work/round3926/target
cargo +stable test --locked --offline --manifest-path src/node115-consensus/Cargo.toml --lib highest_qc_history_selects_round_leader
cargo +stable test --locked --offline --manifest-path src/node115-consensus/Cargo.toml --test advance_round_vectors --test highest_qc
```

## Evidence

Change types: non-ui

Proof of change: trace.log records selected ELF VA windows decoded from
four FDE starts, body hashes and three RELATIVE slots. At 0x2e087a2
unsigned less or equal skips replacement. On replacement 0x2e08907 and
0x2e0890b copy incoming +0x40 to state+0x720+0x40 before 0x2e08947
calls 0x2e19920. The QC path skips the two TC lookups. After the primary
reset, 0x2e19e72 loads RDX from +0xae0 (saturating successor) and
0x2e19e79 loads RCX from +0x760 (retained QC +0x40). Both earlier TC
lookups load that same RCX field with different RDX values.

Slot 0x64e86f0 resolves to 0x595cb30. RCX via R15 feeds the jailed and
stake queries. RDX via R13 and stack +0x1d0 feeds the schedule remainder
at 0x595dc4f or 0x595e02c. Tag 0x2e and equality of all 20 bytes with
self lead to the leader reset and +0xac0 enable. The naming and schedule
interpretation build on RE-008-proposer-selection-115 and the QC copy
on RE-008-node115-hotstuff-vote-and-qc/highest-qc-retention.

Test results: 5/5 focused Rust tests passed with cargo/rustc 1.97.1,
including replay of saved advance vectors. 33/33 single-bit instruction
edits detected. At base zero the stake helper at 0x595e759..0x595e79b
uses snapshot 0 for 1999 and reaches 1800 for 2000. The first snapshot
has two equal unit weights alternating addresses 1 and 2. The second
has only 3. With accepted QC round 2001, slot 2002 selects 1 then 3
respectively. The regression checks each possible local address.

Runtime logs: before.log uses the base plus the new test with the
RoundProposers initializer removed and &history passed directly to
process_certificate. This queries 2002 and misses leader 1. mutant.log
uses the final source with both select_for_rounds arguments set to
self.highest_qc.f40, selecting slot 1999 instead. Both fail at 1999/1
(exit 101). after.log records the passing commands. Dependency warnings
on stderr are outside these stdout logs.

## Limits

RoundProposers is explicit. The caller must supply the full QC retained
for that advance. The test starts empty so the incoming QC wins. Passing
bare ProposerScheduleHistory still queries the selected round for both
inputs. Automatic binding inside voting.rs remains open, especially for
equal or older incoming QCs where the stored payload wins. A summary
alone lacks +0x40. No proposal changes, captured execution, runtime
timer validation, native code comparison, normalization or gate claim.

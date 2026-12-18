# RE-008: second Proposal writer remains unmatched

Issue #3928, staking slice A, bx_wcpz3wf6_agent-2. Target: Linux x86-64
node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline: `06873047c6`. Intended files: this packet only.

## Bounded question and observations

The previous [Proposal packet](../RE-008-i3928-staking-proposal/README.md)
left the second path at call site `0x21fc01b` open. It reaches the complete
952-byte `.eh_frame` FDE `0x241d410..0x241d7c8`, below `0x3000000`.
No registry window covered this FDE at the baseline. All addresses are ELF VAs.
The verifier checks the target digest, caller boundary, call instruction and
destination before interpreting the writer.

The header combines flag byte +27 with a seven-element map/array marker.
Immediate bytes spell `title`, `description` and `end`. Calls and field loads
establish these later fields:

| Field | Source offset | Call site | Destination |
|---|---:|---|---|
| end | 88 | 0x241d584 | 0x226cf70 |
| votes | 48 | 0x241d5c2 | 0x2d57390 |
| proposer | 100 | 0x241d5fc | 0x24a5850 |
| quorum | 80, word load | 0x241d611 | 0x2459ba0 |
| category | 120, dword load | 0x241d626 | 0x245a590 |

Unlike the earlier 579-byte borrowed-buffer writer, this path directly writes
key bytes and grows the vector through `0x231e050`. The owned `Vec<u8>`
serializer is a candidate explanation. `repr(u32)` is an explicit modeling
assumption, not proof of the original enum declaration. The method bodies,
category mapping and helper identity on this path are not established by
these call edges alone.

## Implementation and negative result

The independently authored Rust candidate reuses the licensed types from the
previous packets. It builds with Rust 1.95.0, serde 1.0.228, rmp-serde 1.3.0,
rmp 0.8.15 and chrono 0.4.38. Release overflow checks, 16 codegen units,
ThinLTO, PIE and save-temps are explicit. `src/main.rs` is a link anchor;
it and the captured node are never executed. The Rust unit test runs the
candidate serializer for all four category labels and checks field order,
empty votes, leap-day time and a two-byte unsigned quorum.

Two clean builds must agree on every candidate byte and relocation record.
The no-LTO and renamed-title variants retain their complete extents in
`records.json`. The verifier rejects equal extents pending further analysis;
it does not truncate, pad, transplant bytes or report a masked partial match.
ThinLTO recovers inline buffer operations but leaves instruction differences.
The renamed key must change the compiled body. Full raw target and candidate
bytes are preserved for review; target bytes never enter the Rust build.

This is negative evidence, not a byte-window win: **0 FDEs and 0 bytes credited**.
No registry or acceptance gate is changed. Full helper, literal/table binding,
CFI and whole-component identity remain open. Next investigate the redundant
vector pointer/capacity reloads after inline key writes, and the 24-byte versus
40-byte stack allocation, before attempting relocation qualification.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Python 3.12 with pyelftools, GNU binutils, Rust
1.95.0. Replay from the repository root:

```sh
p=research/work-items/RE-008-i3928-staking-proposal-owned
CARGO_TARGET_DIR=$PWD/work/proposal-owned/tests cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml"
python3 "$p/verify.py" --rebuild
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: `records.json` preserves full candidate extents, source hashes,
raw bytes, relocation records, target observations and call edges for the
previously open second path. No new equivalence is asserted.

Runtime logs: `offline.log` contains actual offline build/comparison and unit
test results. The existing chrono `bench` cfg warning is retained. No captured
binary, network service, private fixture or chain action was executed.

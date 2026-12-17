# RE-010 #3920 DEX clearinghouse oracle append

dex-registry, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d3251a045921e0bf4b8b4740f7e03273a23a8cdf.
Rust src/dex-registry/src/registry/oracle.rs at replay
0ffa7365ca4789a8ccb6ec9f4280bbb1cbbe4384d91ca736d7b1eee4b0952a55.

## Evidence

Change types: non-ui

Runtime logs: [offline.log](offline.log). From root run
`bash research/work-items/RE-010-node115-dex-disable-precedence/oracle-append/replay.sh`.
Includes tool versions, FDEs, ELF VAs, bytes and output SHA. Only independent
Rust ran. No node execution.

Proof of change: Base lacks the concrete asset step (E0432). OracleStep joins
the [previous caller](../pair-commit/README.md) with the [entry analysis](../../RE-007-node115-asset-registration-path/README.md).
0x38b4206 feeds 0x446bf60 and forwards its two success words to 0x3f10940.
Within the 666-byte FDE the 0x3c42130 failure bypasses all oracle effects.
On success the +0x378 sentinel skips key tracking. Otherwise a tree hit
bypasses 0x3709480. Its miss call before the assertion is modeled as set
insertion. At 0x446c0f6 an unequal remainder traps. Rust surfaces this
separately and keeps earlier effects. The 12 stores initialize 84 bytes
across three lanes, excluding four trailing padding bytes each. Two copy
the supplied stamp and one loads 0x7bd538. Only checked word zero equal
to one and both non-sentinel fields enable 0x3cdfaa0. Its tree arm replaces
a hit at 0x3cdfe0e or inserts on miss via 0x37076f0. A logical map models
this effect. Internal representation transitions remain unverified.

Test results: 12 tests per profile on working base, including new and live
registration followed by rejection. All 20002 static comparisons passed.
The oracle decodes the reciprocal, store displacements, widths, constant
loads and tag immediate. Wrong modulus, nonzero tag and copied third stamp
diverge in 4996, 1250 and 10002 cases. Rerunning sibling pair-commit/replay.sh
preserved the 655360-case stream SHA-256
bd72a82455d367bc2ed302102be1d6036d5dea3ec8d34c87a70657fa1874a621.

No machine-code comparison, normalization, layout closure or gate requested.
Growth, panic, key helper internals and stamp meaning remain external.
Next replace the metadata callback with 0x3c42130 validation and rollback.

After rebase, unrelated 09c3eac6f added tests/adversarial.rs whose lines
29–32 fail E0308 against the four typed Main fields. Replay now names
the three original test targets explicitly. Historical pair replay above
preceded this upstream addition.

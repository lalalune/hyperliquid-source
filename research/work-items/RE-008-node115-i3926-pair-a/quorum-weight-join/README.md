# RE-008 #3926 · Both weighted and count decisions in one quorum build

Consensus, Linux x86-64 node #115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 1dbab69412afe60990cb5a32dd7c653175d39a3b. MIT static experiment.
No changes to the parent harness or production crates.

## Reproduce

From repository root with rustc 1.95.0, Python 3.12, pyelftools, Capstone
and GNU binutils. Versions and offline results in tests.log and trace.log.

```sh
p=research/work-items/RE-008-node115-i3926-pair-a
z=$p/quorum-weight-join
w=$(bash "$p/quorum-drain-archive/build.sh")
bash "$z/build.sh" "$w"
python3 -B "$z/check.py" "$w" > "$w/report"
cmp "$z/trace.log" "$w/report"
"$w/before"
"$w/a/weighted/tests" --test-threads=1
"$w/a/weighted/cases" --test-threads=1
```

Only new local Rust tests execute. The sibling replay pins the parent inputs
and checks the unmodified caller and cleanup baseline. The new build replaces
ext_weigh and its opaque storage in scratch. It uses the parent's checked
release PIE settings, eight base and six vote units, import limit 80 for votes.
The two archive pairs and their 14 objects agree within each run. Separate
scratch runs reproduced trace.log. The parent allocator shims are test only.

## Evidence

The old predicate ignored weights and tested length above three. With a
zero count threshold it rejected one key and accepted four. For weights
[7,3] key 0 passes. For [2,1] keys 0,8,9,10 tie and fail. These predictions
use the selected-key miss and independent saturation rules in
RE-008-node115-saturating-stake-predicate and the strict wide comparison
at 0x4d3e2e7 through 0x4d3e305. See RE-008-node115-stake-count-gate
for the two source fields and ordered count guard. The new tests cross 13
cases with all eight combinations of ring and tree representations, including
a wrapped seam, distinct keys, both saturation boundaries and NaN.

Original ELF VAs, end exclusive. Full readelf FDE against STT_FUNC.
The first column of counts precedes placement. The second uses S+A-P
on every compiler RELA operand with A=-4. No masks.

| VA range | raw | placed | fields |
|---|---:|---:|---:|
| 0x28aa050..0x28aa36e | 758/798 | 798/798 | 10 |
| 0x4d3e1a0..0x4d3e30d | 351/365 | 365/365 | 4 |
| 0x2738a80..0x2738c7f | 487/511 | 511/511 | 6 |

The new evidence links both actual compiled predicates by exact mangled
symbol from caller fields +243 and +610. The former uses GOT slot
0x64e6a98 with RELATIVE addend 0x4d3e1a0. The latter is direct.
Each of 1,674 single-byte changes and both swapped operand pairs fail.
The compiler's two sat_sum references now perform real reductions.
An initial direct lookup produced 350 bytes. Retaining the voter reference
on a miss with black_box models an extra closure capture, following the
layout experiment in RE-008-node115-consensus-staking-logic-byte-matches.
It contributes no vote weight. The original reason for this capture is unknown.

## Limits

Placement uses target addresses. Local source locations differ from the
38-byte validator_stakes.rs path at 0x44ae86 and line/column pairs
30:15 and 26:15. The initial path check incorrectly included a NUL.
The selected and total folds are 964 and 690 bytes versus 515 and 669.
No recursive identity, allocator equivalence, recovered private types,
unwind behavior or node execution claimed. No new denominator or gate.
Controller may associate this join with existing comparisons. Next isolate
why the total reduction differs at 0x4e406f0.

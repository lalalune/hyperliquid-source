# RE-001 #3929 · Outcome deployment in the alternate vote and MessagePack paths

Action-wire. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 669267a1a0. Static only. Three S3 residuals with empty
attribution. All addresses are ELF VAs with exclusive ends.

## Evidence

The [earlier vote packet](../RE-010-i3919-exchange-vote-outcomes/)
kept the clone at 0x2938c20 as a control. Its own VoteGlobalAction
caller 0x2936420 subtracts 20 from the tag before indexing 0x5fdc9c.
Entry 84 reaches 0x293669c. The code adds 8 to the input, clones into
a temporary at 0x29366a6, copies 176 bytes to destination +8 and writes
104 at +0. The checker also verifies the call at 0x285c426 and tail jump
at 0x293a973. All 13 clone switch entries at 0x5fe058 reproduce. Arm 12
at 0x2938e7f reads the count at +24. The two LEAs and add starting at
0x2938e90 compute 22 times that count. At 0x2938ec9 the loop copies
bytes 0..2, 18..22 and 2..18, then advances both cursors by 22.

The [OutcomeDeployOperation serializer](../RE-010-alt-action-serializers/)
at 0x2902a60 calls 0x226fb50 at 0x2902c31. The latter calls the borrowed
row writer three times and the owned writer once. 0x2272c10 calls the
owned writer four times. [comparison.json](comparison.json) lists each
site. The borrowed keys at 0x616a93, 0x459fa4 and 0x616a9a are variant,
user and allowed. The owned form emits the keys inline. Both pass 20
address bytes through slot 0x64e4d08 to 0x2eabb50. The variant switches
at 0x5f572c and 0x5f5754 match the five labels of the independent
[permission row probe](../RE-001-node115-outcome-sub-deployer-rmp/).
The two helpers at 0x275bf40 and 0x275c1f0 match after relocation,
including the +12 reference inside registerQuestionFromTemplate.
Both helpers already have registry entries and get no further credit.

## Implementation and comparison

Reuse the MIT sources and locks of both linked probes. The nine-CGU
clone exposes the valid slice size bound before copying DeploymentRows.
The original compiler's justification for eliminating an overflow
branch remains unknown. The 16-CGU serde row uses the same 22-byte
stride. The two models do not establish the exact original Rust types
or that every 22-byte row is valid input. Both use rustc 1.95.0,
ThinLTO, opt-level 3 and checked overflow.

| Whole FDE | Raw equal | Outside RELA | Fields |
| --- | ---: | ---: | ---: |
| 0x2938c20..0x2939bb0 | 3557/3984 | 3552/3552 | 108 |
| 0x2d1bd20..0x2d1bf62 | 522/578 | 522/522 | 14 |
| 0x2d1c2c0..0x2d1c5d3 | 740/787 | 739/739 | 12 |

Three relocation-qualified functions, zero raw-identical and zero
unmatched in this set. The only fields are compiler PC32, PLT32 and
GOTPCREL disp32 with addend -4. The checker rebuilds twice and checks
each placement, including distinct callees and data in this unit.
The clone CIE, FDE and 212-byte exception table match after pointer
placement. Both row CFI programs match with no LSDA. A low-bit flip in
each byte, wrong lengths, clone symbol and addend changes and one
mutation per switch entry are rejected.

## Reproduce

Run from the root with Python 3.12, Capstone 5, pyelftools 0.33 and
fresh directories. Only build tools and independent Rust tests run.
The permission test covers both boolean values, all five variants,
map and sequence forms, leading zeroes and six buffer capacities.

```sh
set -eo pipefail
p=research/work-items/RE-001-node115-residual-outcome-actions
c=research/work-items/RE-010-i3919-exchange-vote-outcomes
s=research/work-items/RE-001-node115-outcome-sub-deployer-rmp
bash "$c/build.sh" work/i59clonea
bash "$c/build.sh" work/i59cloneb
python3 "$c/census.py" work/i59clonea work/i59cloneb | diff -u "$c/offline.log" -
cargo +1.95.0 fetch --locked --manifest-path "$s/probe/Cargo.toml"
cargo +1.95.0 test -j2 --offline --locked --manifest-path "$s/probe/Cargo.toml" --target-dir work/i59perm/test
python3 "$s/census.py" work/i59perm --build
python3 "$p/check.py" work/i59clonea work/i59cloneb work/i59perm | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The fetch is needed only if the locked impl-serde 0.4.0 is uncached.
Append `--register` to check.py and run `make catalogue` to regenerate.

## Results and limitations

Only the three new placements count. Vector callees in the clone build
measure 549, 715 and 1,658 bytes against 500, 684 and 266. No transitive
helper, allocator, vtable or whole-ELF claim. No gate change. Next
compare the alternate 456-byte priced-template clone's call bindings.

# RE-002 #11388 · Fee-history height overflow and cleanup

EVM RPC, Linux x86-64 #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base a067f2b96c3ef16e442ed7647f19a38c22d3f8f4. MIT probe and replay.

## Reproduce

Run from repository root with work/ present and the tls-reader-edge
prerequisites (Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, ar 2.42,
rustc 1.95.0 x86_64-unknown-linux-gnu).

```sh
d=research/work-items/RE-002-i11388-fee-history-drop-inlining/tip-overflow-exit
python3 "$d/replay.py" >work/exit11388
cmp work/exit11388 "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

The earlier stored-tip-return projection stopped at wrap. The RE-011
admission packet identified the tag 9 diagnostic. This packet joins
them through both selector paths and measures the cleanup arguments.
[Raw ELF VA traces and all cases](offline.log) include the enclosing poll
FDE via sibling replay and converter, constructor and display FDE checks.

At 0x2a1fe06 the initial poll block loads future fields +0x70 (resolver
context), +0x80 (count), +0x48 (selector) and +0x50 (explicit height).
The projection starts after positive count and percentile admission at
0x2a1fe8b. The count caps at five. Low selector 5 skips resolution.
Selector 4 clears +0x98 and reduces the capped count by one before lookup.
For count one this leaves zero at the range calculation. The poll still
checks the height increment. Other tested selectors use the stored tip
except 5. These are numeric selector observations.

At 0x2a1fefd an all-ones height increments to zero. JNE falls through,
skipping 0x2a200bc. At 0x2a1ff88 BPL becomes 9. R15 takes the high-bit
sentinel and the cleanup at 0x2a207fb skips zero and sentinel capacities.
Otherwise slot 0x64df4a0 receives the pointer, capacity times eight and
zero. The future bytes +0x2ee and +0x2e8 become 0 and 1 respectively.
After 0x29eaf30 returns, the sentinel comparison routes to the tag store
at 0x2a208ab. The call at 0x2a2093b receives rsp+0xb0 in RSI. Slot
0x64e2230 resolves to 0x1705060. Tag 9 selects first-stage index zero,
then code arm 0x5bdbf5a and display arm 0x5bd8020 with the 19-byte
message `invalid block range`. Tag 23 has a different display arm.

## Implementation and comparison

Independent outcome.rs uses checked addition and a bounded count. Two
rustc --edition=2021 -O -C overflow-checks=yes builds agree by SHA-256.
Only the probe runs. replay.py projects selected Capstone instructions
over synthetic registers and fixed memory offsets. It tracks live widths
and branch flags only. Opaque payload copies use scratch values and do
not determine predicates. Calls use the sibling normal resolver result,
SysV preservation and returning cleanup hooks. Input columns are selector,
explicit height, stored height, count and capacity. Output is lookup count
then either range start and length or error tag and cleanup byte argument
(zero for skipped release).

## Results and limitations

1,080/1,080 agree, with 720 range continuations and 360 error exits.
Six changed instructions produce 360, 84, 360, 180, 360 and 24 differences.
The stack low-byte substitution uses the synthetic aligned stack base.
No byte masks, Rust identity registration or gate requested. This excludes
zero input count, rejected percentiles, actual allocation effects, unwind,
opaque payload identity, later range execution and response serialization.
Next trace whether the zero effective count from selector 4 and count one
reaches the archive reader or takes an earlier exit.

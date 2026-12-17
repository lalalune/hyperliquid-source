# RE-011 #3918 · first-frame account rollback

Component evm, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e55746b6f7b2a9256efacd3515eb925f355e5527 delivered journal rows
to an external callback. Independent MIT Rust in
src/node115-transient-rollback-branches/reserve.rs now supplies that
callback for both transfer tags. Source SHA-256 at this step
9bb24f02c36bca0843227850cd18857173fe4df7a7fbddd8d137e9b5b10b2b59.
The separate sstore-journaled implementation already handles touch
undo for its typed records. This adds raw row processing and balance
undo on the actual frame path.

## Reproduce

Run from root with work/ present, Python Capstone and cached locked
crates. Versions and exact static slices in offline.log. Only the
independent Rust runs against synthetic inputs.

```bash
d=research/work-items/RE-011-node115-transient-rollback-branches/account-undo-i3918
python3 "$d/replay.py" >work/account.log
cmp work/account.log "$d/offline.log"
bash "$d/check.sh"
```

## Evidence

offline.log gives raw ELF VAs, FDE bounds, bytes and instructions.
Text offsets subtract 4096, jump table file offsets equal VAs.
At 0x2971195 RELATIVE 0x64e6d68 supplies the callback at 0x29711f7.
CL is unsigned spec >= 3. The signed dwords at table 0x942248
select 0x5be358e and 0x5be34be. Tag 2 compares all 20 address bytes
to nineteen zeroes followed by 03 only for nonzero CL. Equality
returns before lookup. Otherwise the 0x5be2230 result byte +140
is masked with 251. Tag 4 reads addresses at +1 and +21, then four
little-endian limbs at +48. ADD/ADC at 0x5be3505 writes +40..71
before the second lookup. SUB/SBB at 0x5be39d4 wraps independently.
Null paths at 0x5be3acf, 0x5be3a40 and 0x5be3529 are projected as
missing key errors. No unwind equivalence is asserted.

## Comparison and limits

The transfer-frame-i3918 producer and provider-frame-i3918 routing
supply the forward expectations. Whole integer net effects check two
rustc -O builds through enter_frame, transfer, finish_transfer and
provider. Each passes 12,168 cases with 5,616 insufficient, 1,944
overflow and 4,608 proceed, plus exception, partial writes, wrapping
and same-key controls. Six Rust mutations fail. On overflow no tag 4
exists, so the source debit survives this checkpoint even when tag 2
clears the touch. Later transaction effects remain unknown.

tests.log records the focused checks and historical comparisons.
Resolved unique account references stand in for the native table.
No binary execution, compiled placement, masks, window or gate claim.
Next resolve the different same-key and flag behavior of tag 1 sharing
the subtraction tail.

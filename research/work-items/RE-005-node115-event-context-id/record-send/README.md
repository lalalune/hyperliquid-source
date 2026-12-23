# RE-010 #3914 · Ledger delivery at the recorder boundary

Linux x86-64 l1-shared, #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 4dc3907a4129628dd2b108fda06a8b6bc3052fb2. Static target analysis.
The previous ledger_record.rs ended at Sent. The independent path module
src/node115-event-context-id/ledger_send.rs now projects the subsequent
writer arguments or vector decision for those initialized record images.

## Reproduce

From root, Python 3.12, GNU binutils 2.42 and rustc 1.95.0. No dependencies
or target execution. Only the synthetic Rust probe runs.

```sh
d=research/work-items/RE-005-node115-event-context-id/record-send
bash "$d/replay.sh" work/i3914/send3 > /tmp/send3.log && cmp /tmp/send3.log "$d/offline.log"
```

## Observations and inference

[Raw log](offline.log) includes FDEs, caller tails and complete sink disassembly
in ELF VAs. The three E8s at 51fbf44, 51fc726 and 51fc8c1 pass RDI at
state+798, delay from +b68, RDX at stack+4/4/44, RCX at +30/30/50 and
R8 at +10 with the 24 bytes from state+b50 (hex offsets). See record-utc
for the complete callers. At 51ca4f4 the sign test and conditional move
on recorder+b0 distinguish the sign bit alone (4e3c5a0 gets first sample
and original record), nonnegative capacity (append), and other negatives.
Sign+1 also takes append in machine code. No valid vector is inferred there.
The length at +c0 triggers growth only on equality. The memcpy destination
uses +b8 and stride f8 before incrementing length.

Remaining selectors skip on zero header date, else call UTC at 51ca59d.
The delayed clock remains a callback. At 51ca6f9 through 51ca755 the
second sample goes both to RSI by address and into the group at +100,
with number at +f8 and header time at +10c. RDX points at stack+30.
This explains why replacing the first sample with the block time would
be wrong. Mode names follow RE-010-i3917-block-event-drain.

## Results and limits

480/480 synthetic cases per optimization level, two matching logs.
Stack-frame oracle transcribed from stores. Shifting the time by four
bytes fails. Invalid capacities and flags model branches only. No runtime
writer, allocation, drops, unwind, or byte match claimed. No new window
or gate. Next bind the delay operand and checked time helpers.

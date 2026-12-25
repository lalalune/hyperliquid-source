# RE-011 #3918 · Transient map cleanup on reserve failure

HyperEVM (evm), Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `93dd8f27ab00e90fd6fda0589ab4ac129bcfddfc`. Static ELF VAs, ends exclusive.

## Reproduce

From the root use the [two offline locked Rust builds](../transient-insert-3918/README.md)
of the parent journal harness with -Csave-temps, rustc 1.95.0 (59807616e),
Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7. No compared ELF runs.

```bash
q=research/work-items/RE-011-node115-journal-checkpoint-revert/reserve-cleanup-3918
python3 -B "$q/cleanup.py" work/i3918build work/i3918b >work/cleanup3918.json
diff -u "$q/results.json" work/cleanup3918.json
```

## Evidence and comparison

The prior callback comparison left RCX and unwind cleanup unresolved.
Trace the two reserves from the insert proof. At 0x5be1771 the address
reserve loads RCX with 0x5be0fe0. Storage clears ECX at 0x5be1336.
Shared rehash 0x5be0cb0 saves RCX through R12 into [rsp+24].
The cleanup at 0x5be0fbf passes rsp+16 to the scan guard. It reads
the callback at +8, skips the scan for null, and calls R14 at 0x5be1096
after clearing both control bytes. The item count decreases after return.
Both reserve tails separately call the resize guard at operand +1071.

| Compiler role | Unique target FDE | Raw equal |
|---|---|---:|
| Outer bucket drop | 0x5be0fe0..0x5be1017 | 52/55 |
| Rehash scan | 0x5be1020..0x5be10d6 | 182/182 |
| Resize guard | 0x5be10e0..0x5be1131 | 78/81 |

[Two-build log](results.json) includes object, linked and target bytes.
Both tail jumps and both ordinary reserve frees (+1014) converge on
0x64df4a0 resolving to 0x635de30. The build uses _rjem_sdallocx at
all four sites. The outer drop reads a nested mask at +32 and control
pointer at +24. For nonzero mask m and nonzero computed size it frees
ctrl - 64*(m+1) with size 65*(m+1)+16. The resize guard uses dynamic
stride and alignment instead.

312/318 raw, 310/310 outside two four-byte GOTPCREL fields, 318/318
after placing the slot with S+A-P. All 310 flips, two omissions and 96
shifts fail. Ten redirected operands including exchanged guard calls
pass masking but fail the endpoint comparison.

All three windows already exist (rust-core and upper twins). Record
the journal caller relationships only. No allocator body identity,
exception-table routing, runtime or gate claim. Next verify landing
pads against the linked Rust exception tables.

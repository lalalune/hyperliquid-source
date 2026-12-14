# RE-012 | Bound the node #115 profiled-lock tracking origins across eleven constructor sites

Component net-utils (transport). Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `dddf1758cb918c3bdbd05fb854217fa69ada01d7`. Addresses are linked ELF virtual
addresses before load bias. All analysis is offline.

## Does another paired observer constructor supply a tracking period?

The [existing analysis](../README.md) establishes two disabled ABCI
constructors. The Rust implementation still asks callers for an explicit
period to enable writer-overlap tracking. This checks the other callers
of the same observer factory before assigning a period to them.

## Observations

The relocation at 0x64e5c00 points to 0x47721f0. A scan over the entire
linked .text section finds 22 FF 15 RIP-relative call candidates to this
slot and zero E8 rel32 candidates to the same entry. All 22 are instruction
starts in 11 completely decoded unwind extents. Each contains one adjacent
ECX=1 setup and call, then an ECX=0 setup and call. On ordinary return
from the calls, the sequence through the selected store contains no jump
or return. Each writes the same 32-bit 1,000,000,000 nanosecond sentinel.

| Base and offset | Store VAs |
| --- | --- |
| R15 + 0x128 | 0x2503904, 0x2503ef0, 0x250446c, 0x25049d0, 0x2504f14, 0x25054a3, 0x2505a47 |
| R14 + 0x128 | 0x5649bfa |
| R13 + 0x128 | 0x567c165, 0x567c6ca |
| RSP + 0x498 | 0x24b86ce |

At the stack site the observer destination addresses are RSP+0x4c8
and RSP+0x770. Subtracting the first observer offset 0x158 yields
RSP+0x370, immediately after two qwords initialized to one. The sentinel
is at +0x128 relative to that inferred payload. The allocation and copy
use 0x730 bytes starting at RSP+0x360.

At 0x4fcaf76 the writer compares +0x128 with this sentinel. Equality
jumps to 0x4fcafaf, bypassing the report call at 0x4fcaf9a. That branch
still reaches the separate minute-counter path. This distinction rules
out using the minute window as the missing overlap reporting period.

## Interpretation and limits

The paired-call search adds nine sites beyond the two previously cited.
None justifies enabling the Rust tracking origin. This is a negative
result for this call family only. There may be inlined constructors, other
slots, indirect calls through registers or later field updates. The stack
payload identification is inferred from the surrounding layout. Unwind
extents support instruction alignment, not a proof of every possible entry.
Next trace writes after constructor return before adding an enabled default.

The replay needs the workflow's Capstone 5.0.7. It checks the full caller
extents independently of the selected GNU disassembly slices and records
a hash per extent. Four mutations per caller run below the image digest
check. They change the call displacement, mode, field offset and sentinel.

## Replay

From the repository root with the pinned LFS object and GNU binutils on PATH.
The [target transcript](target.log) retains the selected instructions and bytes,
the containing unwind ranges and relocation destinations. Tool versions affect
disassembly formatting. No machine-code similarity metric or masking is used.

```sh
mkdir -p work
python3 -B research/work-items/RE-012-node115-lock-profiles/lock-tracking-origins/replay.py > work/lock-target.log
diff -u research/work-items/RE-012-node115-lock-profiles/lock-tracking-origins/target.log work/lock-target.log
```

Python 3.14.7 / GNU objdump (GNU Binutils) 2.47.20260726. No captured program was executed.
No component gate changes or whole-parser or whole-node equivalence claims.

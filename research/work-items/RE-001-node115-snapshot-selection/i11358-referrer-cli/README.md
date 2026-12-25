# RE-001 #11358 — Which snapshot route does compute-referrer-states use?

Node runtime and info-server, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `7f21f18d2f99514a8d8d5c84635931ecb883bada`. Static observations and
conditional inference only. Scope is the selected initial executor fallthrough.

## Evidence

Change types: non-ui

Proof of change: At this revision src/hl-node/src/cli.rs requires both paths,
but src/hl-node/src/main.rs sends this command to the fallback returning 3.
RE-012-node115-cli-command-target-table identifies case 12 and
RE-012-i3921-save-l4-snapshot-dispatch-twins lists its call. This replay
connects the case to the actual selector, state input, output and normal
cleanup. The Rust gap remains open.

* Assume the parent copy in RE-012-node115-cli-command-dispatch-origin and
  tag layout from RE-012-cli-config-115/CONTRACT.md. In linked ELF VAs,
  the straight path from 0x2ae4233 passes the three logged conditional
  jumps without taking them. Its only writes to RBP and R14 set the former
  to 2^63 and the latter to that value plus one. The table at 0x60411c
  selects 0x2ae5c15 via index 10. Adjacent tag 13 goes to 0x2ae464d.
* Parent +0xd0/+0xd8 supply input pointer and length to slot 0x64e73d0.
  Its relocated wrapper calls 0x422e410. AL odd takes the diagnostic edge
  ending in UD2 if the call returns. Even returns RDX as RAX. Case 12
  saves it in R12 and passes it as RSI alongside the parent +0xe8/+0xf0
  output pair in RDX/RCX. RDI points at the saved selector, R8D is zero.
* Thus 0x273bb27 jumps, 0x273bbb0 falls through and 0x273bbf5 jumps.
  The 16 bytes at state +0x970 and a pointer to the saved state pointer
  feed 0x231ef30, whose output feeds 0x2daff70. The latter result is
  referenced through stack +8 at 0x273bc6d. Writer 0x26a4970 receives the
  output pair in RSI/RDX and location 0x642cd18 in RCX. This is the
  no-height arm. No L4 option bytes are consulted on this path.
* If writer RAX is nonzero, 0x273bc87 calls through its first word's
  pointee. Effects unresolved. On normal wrapper return 0x2a9ff60 consumes
  the saved state argument. Output then input capacities (+0xe0, +0xc8)
  independently gate calls to 0x635de30 with pointer, capacity and zero.
  Assume SysV register preservation, valid independent buffers and no unwind.

## Reproduce

Test results: Python 3.12.3, Capstone 5.0.7 x86-64 Intel, GNU binutils
2.42 for inspection. Run from repository root with assertions enabled.

```sh
p=research/work-items/RE-001-node115-snapshot-selection/i11358-referrer-cli
python3 "$p/replay.py" | diff -u "$p/trace.txt" -
```

Runtime logs: trace.txt gives raw selected instructions, signed PC-relative
FDE starts and sizes from .eh_frame, table bytes and RELATIVE targets.
Text file offsets subtract 0x1000. The prefix log filters to jumps and
writes to the two tracked registers. Six direct and three relocated call
sites resolve to FDE starts. Both in-memory mutations (tag 13 substitution
and selector increment removed) fail the same checks. No captured execution,
Rust comparison, masks, whole-function credit, window or gate requested.
Next resolve how the writer chooses its serialization route for this output.

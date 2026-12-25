# RE-005 #3917 bridge withdrawal Once dispatch

Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2cf2080ba744ff67215e650b34be837da79db7bc. Static only.

## Reproduce

From root with Python, pyelftools, binutils and Rust versions in the logs:

```sh
q=research/work-items/RE-005-node115-bridge-request-mutation/withdrawal-once-dispatch
python3 "$q/replay.py" | diff - "$q/trace.log"
(readelf --version | head -1; readelf -wf artifacts/node/115/hl-node | grep -E 'pc=0+(44d83f0|5c87d50|155fd80|1568980|1680c10|5c9d1a0)') | diff - "$q/fde.log"
```

## Evidence

Change types: non-ui

Test results: Two locked offline release builds of src/bridge and the existing
RE-011-node115-bridge-identity-batch-1 probe (its verify.build flags, PIE,
opt-level 3, overflow checks, one codegen unit) passed. make doctor passed.
make verify stopped on an unrelated packet digest for
src/node115-agent-erase-state/nonce.rs. Catalogue check pending at capture.

Proof of change: Batch 2 bound the 403-byte wrapper operands. Here the same
object's .text.withdraw relocations lead to its own data and both callbacks.
Original ELF VAs, FDEs in fde.log. The post-debit load at 0x44d846b and the
slow path use the same cell +24, initially 3. Its initial function pointer
relocates to 0x1568de0. Both 24-byte location records agree including
once.rs:219 columns 20 and 49 and the referenced 76 path bytes.
The 40-byte vtable at 0x63fe250 matches including its null drop, size,
alignment and relocation positions. Once at 0x5c87d50 saves RCX and RDX
at rbp-80 and rbp-72. At 0x5c87e3c it restores the receiver into RDI and
table into RAX and calls +32 (0x155fd80), leaving +24 (0x1568980) unused
at this site. The callback consumes the pointer, checks the poison byte
at RSI+4 and on success calls through the cell and stores 24 bytes.

Runtime logs: trace.log records both object and target bodies. Each is
66/78 raw equal. Applying only compiler PC32/GOTPCREL S+A-P at offsets
62, 68, 74 gives 78/78 twice per build with no residual mask. The location
and two GOT slots are target placements. Relative addends resolve the
unwrap and poison destinations. Wrong dispatch offset, changed poison
immediate and redirected poison slot all fail in each build.

## Limits

These are existing dependency windows, no new registrations or gates.
The probe's mode thunk ends at an external symbol and does not reproduce
the initializer. This checks selected Once instructions, not all scheduling
or exception paths. Next check poisoning through the actual unwind entry.

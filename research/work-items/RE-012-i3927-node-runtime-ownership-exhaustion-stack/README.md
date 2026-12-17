# RE-012 #3927: exhaustion-stack error owner in both listener polls

Component: node-runtime. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout: `b659f4b9efc79b7f76fd80ae79360d08b696bdea`
(refs/remotes/coordinator/w10). New code is MIT. All addresses are linked ELF
VAs; ends are exclusive. Only static parsing was performed.

## New result and overlap

The two receivers explicitly left unresolved by the error-dispatch packet
are now bound: **0x2a64bc4 and 0x2b9102f dispatch to 0x2a01a40 on an
80-byte exhaustion diagnostic object**. They do not select the 64-byte
I/O-error destructor 0x2a01b00. This closes a concrete ownership edge in the
unmatched listener polls; it does not establish full poll identity.

Reviewed retry-state, listen-bind, bind-unwind, terminal-unwind and
error-dispatch packets, the seed catalogue (no inferred address seeds),
TCP-formatting-link and checkpoint-scan diagnostic-construct. The latter
already compares the constructor family; this packet claims no new match
for those helpers. It connects that family to these specific poll receivers
and follows their exceptional ownership. The prior worker commit
`c9acde4d56b7864659c7d13805afba4b9c40a94b` contains temporary-drop work
absent from this refreshed tree. It remains in Git unchanged; this packet
neither restores nor repeats that result and has no dependency on it.

## Original evidence

Actual FDEs are checked, not inferred from address spacing:

| Role | Range |
| --- | --- |
| Poll A | 0x2a64130..0x2a64bd7 |
| Poll B | 0x2b905a0..0x2b91042 |
| Exhaustion conversion | 0x2a02000..0x2a0206e |
| 80-byte constructor | 0x2a020b0..0x2a02157 |
| Owning destructor | 0x2a01a40..0x2a01af7 |

The prior retry-state proof supplies the exhaustion context. The new local
proof starts at calls 0x2a643cb / 0x2b9083b to 0x2a02000. Each returned RAX
is saved in R14, +0xc9 is cleared, EBP becomes 2, and a direct jump reaches
retry cleanup. After that call the EBP comparison takes the diagnostic arm.
The cleanup call receives stack+0x58's saved pointer; its internal effects
are not re-proved here. R14 and RBP preservation follows the callee-saved ABI.

The constructor at 0x2a020b0 installs table 0x6444bb8, copies 48 auxiliary
bytes to +8..+0x38 and 24 incoming bytes to +0x38..+0x50, requests 80 bytes,
checks a null allocation, and copies the entire 80-byte aggregate to RAX.
The exact RELATIVE relocation at 0x6444bb8 selects 0x2a01a40. The wrapper
passes its original argument to this constructor with the auxiliary block.
This establishes a different payload/layout from the I/O-error producer.

At 0x2a64ae1 / 0x2b90f43 the returned object moves from R14 to stack+0x20.
The diagnostic receives the address of that stack slot in RDX. Its actual
LSDA row lands at 0x2a64bb9 / 0x2b91024, which saves the exception in R14,
loads the object from stack+0x20 into RDI, loads its table and calls slot 0.
The exception pointer therefore does not replace the receiver. These sites
have action-1 edges to 0x2a64bcb / 0x2b91036 (slot 0x64df4c0) if cleanup
itself unwinds. With normal cleanup return, both poison the nested saved
state and frame+0x195 with 2 before calling 0x63f0a50. B uses a shared tail
through 0x2b90ab8; A is straight-line at this point.

The selected destructor checks dword +8 == 2 before inspecting auxiliary
tag +0x30. Tags 0/3 call 0x2325e00 on +0x10 and conditionally release an
auxiliary buffer using count*56; tag 2 skips; other tags diagnose. Independently,
nonzero qword +0x38 triggers release of pointer +0x40. Normal completion
releases the enclosing object with size **80**. All five release sites bind
slot 0x64df4a0 to 0x635de30. The diagnostic's LSDA edge reaches 0x2a01ac7,
which conditionally releases the +0x40 buffer and then the enclosing object
before resuming. This destructor uses `ff ff` LSDA pointer encodings, unlike
the `ff 9b` assumption in the earlier bind packet reader. No earlier file is
changed. No claim that uncovered external calls cannot unwind is made.

## Replay and controls

From repository root:

```sh
p=research/work-items/RE-012-i3927-node-runtime-ownership-exhaustion-stack
python3 "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
git diff --check
```

Python 3.12.3, Capstone 5.0.7, pyelftools 0.33; initial disassembly used GNU
objdump 2.42 with `-d -Mintel` and bounded VA ranges. Replay authenticates
the entire ELF, checks five exact FDEs and complete decoding, direct branch
and LSDA boundaries, instruction-level producer/receiver/copy witnesses,
relocations, cleanup edges and saved-record equality. Reader hashes are
recorded. `--write` regenerates only this packet's records and compact raw
witnesses. No argument is required for verification; no build is required.

Controls mutate each witnessed instruction to NOPs after digest validation,
substitute the valid 64-byte destructor and non-owning temporary helper,
redirect the release slot, truncate each FDE, and remove three selected
LSDA landings. Rejection must occur in structural/semantic checks before
saved-record comparison. These are checker controls, not executions of
malformed objects. Counts and original output are in validation.txt.

During development, the earlier LSDA reader rejected this destructor's
`ff ff` header. An initially assumed straight-line B resume sequence also
failed at 0x2b90adb. Both were resolved against target bytes; neither failed
assumption is retained as a finding. A NOP control initially exposed a
missing operand-count guard in the new checker, fixed before validation.

## Verification and limitations

`make doctor` passed. `make verify` failed on the unchanged snapshot:
`verify_packets: Packet file digest mismatch: src/clearinghouse/src/margin_tiers.rs`.
The log remains in work/w11-doctor-verify.log; the failure is not bypassed or
repaired outside the assigned scope. Full suite/catalogue belongs to the
coordinator. No inventory or literal analysis was changed or interpreted;
no reproduce claim is made.

This is a static producer/consumer proof conditional on valid frames,
normal constructor/retry-cleanup returns, callee-saved register preservation,
and diagnostic borrowing preserving the stack receiver until unwind. It
does not prove every intervening callee's memory effects, dynamic reachability
of exhaustion, external destructor behavior or LSDA type/action semantics.
The destructor branch observations are not a complete Rust reconstruction.
No Rust comparison, byte normalization, new matched function, coverage credit
or gate change is claimed. The 2727/2722-byte polls remain unmatched against
the existing 2550-byte candidate. Next: recover the source/build conditions
for the complete poll extent and validate the borrowed diagnostic call's
transitive ownership behavior.

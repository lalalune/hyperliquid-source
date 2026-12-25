# RE-005 #3917 bridge request growth error dispatch

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 20d7c4922ca90dd2a25bbff962c120831030786b. Addresses are ELF VAs.
The allocator packet stops at the error slot of the request's grow_one.
Which words select each failure, and where do the panic operands lead?

## Reproduce

From repository root follow ../flat-request-allocator/README.md through
the two direct rustc builds. Reuse those outputs, as in this comparison.
Rust 1.95.0 ThinLTO, Python 3.12.3, pyelftools 0.33 and binutils 2.42.
No additional dependencies or target execution.

~~~sh
p=research/work-items/RE-005-node115-bridge-request-mutation
d=$p/flat-request-allocation-errors
python3 "$d/replay.py" work/dir3917a work/dir3917b >work/error3917.log
diff -u "$d/offline.log" work/error3917.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

- Change types: non-ui
- Runtime logs: offline.log includes the parent replay followed by the complete source and target code, FDEs, object fields, dynamic slots and data.
- Test results: both saved alloc and std objects agree across builds. Seven shifted code operands, three shifted data addresses and swapped line/column all fail comparison.
- Proof of change: follow the actual grow_one +96 symbol through slot 0x64df498. The previous terminal address 0x141e264 branches on zero RDI. The zero case calls capacity_overflow through 0x64df6b0. A nonzero alignment selects handle_alloc_error through 0x64df490. The two successive argument exchanges at 0x141e255 and 0x5c827a4 restore alignment then byte count for rust_oom at 0x5c9af00.

## Implementation and comparison

The same request probe supplies the Rust sysroot dependency objects.
Unlinked equality is 13/21 for handle_error, 15/19 for handle_alloc_error,
16/19 for the allocator error handler and 17/29 for capacity_overflow.
Four full FDEs, zero raw-identical, four relocation-only matches and zero
unmatched. Apply only PC32 and GOTPCREL fields with addend -4. No masks.
The two superficially similar exchange routines have different callees.

At 0x141e280 the 17-byte message is at 0x456d73 and its 24-byte Location
is at 0x63f3cf0. The zero pointer field has an object R_X86_64_64
reference with zero addend and a target RELATIVE relocation to 0x44a7ae.
The initial comparison against the entire section length failed because
the section is 81 bytes including NUL. The length field is 80. Replay
checks all 81 bytes and line 28 column 5 independently. The panic_fmt
slot resolves to 0x1680e80.

## Results and limitations

This connects error handling and panic data for the request caller.
No new registration, first-party byte credit or gate. The two terminal
routines are destinations only. Next compare rust_oom and its hook
selection. No runtime failure, unwinding or full allocator claim.

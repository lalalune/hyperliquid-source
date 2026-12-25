# RE-002 #11364 · Where do eleven RawVec growth paths converge?

Foundation, Linux x86-64 node #115, static ELF VAs
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base c4458b8ac13540770f107ad511c1210134ce628a.

## Reproduce

Use the two [locked offline builds](../l1map-hook-env/README.md#reproduce)
from root with rustc 1.95.0 (59807616e), Python 3.12.3 and Capstone
5.0.7. The peer std and alloc definitions take precedence over visitor
std and core on symbol collision. No captured execution.

~~~sh
b=research/work-items/RE-002-i11364-build-variants/l1map-grow-errors
python3 -B "$b/grow.py" >work/i11364/grow
cmp work/i11364/grow "$b/grow.log"
(cd "$b" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

- Change types: non-ui
- Proof of change: Prior bulk results give the same record 00f025b1c63e7766 for eleven functions starting at 0x5c8b150 through 0x5c8b5b0 at stride 112. The new comparison distinguishes their layouts and joins all 22 call fields to both shared destinations. This extends the vars_os comparison at 0x5c8b310.
- Runtime logs: [Offline bytes and disassembly](grow.log) include complete CIE/FDE pairs, ordered header rows, object hashes and relocation edges.
- Test results: 16 full bodies, 1320 fixed bytes of 1452, 33 four-byte fields, 16 normalized unwind matches. All lack LSDA and type tables. Reject truncation, low-bit changes in each fixed byte, redirected grow calls and shifted diagnostic data. Unwind references compare by destination.

## Observations and inference

R8 and R9 distinguish alignment and size. The four-byte element
uses alignment two, the other ten use eight. There are 24 compatible
grow names in the selected definitions, including three for size 48.
A matching layout cannot identify the source element type.

At 0x5c8b9f0 multiplication overflow or a product above 2^63 minus
alignment stores tag one and zero at +8. A null allocator return
stores tag one, alignment at +8 and size at +16. Success stores tag
zero. Each caller forwards +8 and +16 on error through slot 0x64df498.
Only +8 is needed on overflow. At 0x141e264 zero selects 0x141e280,
whose 17-byte message and raw_vec/mod.rs location 28:5 match the
object. Nonzero selects 0x141e251 which swaps the arguments before
calling through 0x64df6a8.

No local landing pad intervenes here. Actual caller cleanup depends
on its own LSDA. Allocator internals, final link layout and whole
sections remain open. No new registry or gate credit. Next follow
the nonzero path through the OOM hook.

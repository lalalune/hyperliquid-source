# Paired daily streams in seven observer drops

RE-001 #3929. Foundation / rust-core, Linux x86-64 hl-node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Why do these seven cleanups match the same 369-byte optional stream
body while their linked targets differ? In each parent the first
member is at +152, the second at +328. At +85 a call drops the first.
The tail jump at +107 releases the second on normal completion. A
second call at +125 releases that same member on unwind. These
observations constrain the stream separation to 176 bytes.

Each body has 21 placements. Against the existing store build only
indices 3, 14 and 17 change. The 103-byte buffer cleanup calls the
same writer as its outer drop. The 79-byte directory cleanup uses
the same indirect slot as its outer drop. Two writer lengths occur
(442 and 482 bytes). The verifier checks the call edges and lengths,
without claiming equality of the writers. See offline.log for each
stream, parent, writer, buffer and directory address in that order.

Use the existing rustc 1.95.0 ThinLTO output in record 17 of
[the store reconstruction](../RE-008-i3926-rpc-store-constructor/).
The verifier checks the record file and the compiler slice by SHA-256
and removes prior destinations before binding each copy. Neither the
original stream nor any parent or callee receives additional credit.

Run `python3 research/work-items/RE-001-i3929-daily-liner-exits/verify.py`
from the indexed repository root with Capstone. Static replay checks
2,002/2,583 raw bytes, 1,995/1,995 fixed bytes, 147 placements and
2,583 mutations. No captured code is executed.

# RE-015 #3909 • Which serializers consume the price key?

Global configuration (constants), Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working revision 103151d649acd33863f7d6ce79febea0281bbbcf, following
f5b3959b19170f1623ad8758a27db177d17b4117 (pair-and-scalar). Static only.

## Evidence

Change types: non-ui

Proof of change: The previous packet ended at three key encoders.
Scanning all file-backed .text E8/E9 rel32 candidates to those entries
and then to their three immediate predecessors yields exactly 12 edges.
Every hit is a decoded instruction in a complete .eh_frame range.
These are original ELF VAs. Each row groups three two-element array
writers by their shared tail path. The middle writer in each row is the
one whose second element has the duration labels.

| Tuple writers | Shared bridge | Tail jump → key | Duration value |
| --- | --- | --- | --- |
| 0x2287dd0, 0x2288020, 0x228a3a0 | 0x2296980 | 0x2296a62 → 0x25d67b0 | 0x2d4f0a0 |
| 0x41c2790, 0x41be5b0, 0x41c0c40 | 0x41d1d00 | 0x41d1de2 → 0x3671210 | 0x38dbef0 |
| 0x5315f60, 0x5319a20, 0x53139b0 | 0x5322cf0 | 0x5322dd2 → 0x50bc2b0 | 0x4d9cfe0 |

The first tuple moves incoming RSI to RDX and saves incoming RDX in RBP.
At +0x21 serializer byte +0x1c equal to 2 defers the array marker. Other
bytes emit 92 immediately and set the high-bit-only qword sentinel. Both
paths initialize scratch length 0 and count 2 before calling the bridge
at +0x78. NEG overflows only on that sentinel, bypassing the buffered
path. For deferred output the bridge calls 0x25e7c10 with count 2.
0x25eab50 combines 90 with the low nibble to produce the same 92.
The byte loop is skipped for this empty scratch buffer. The bridge sets
the sentinel and restores the key pointer into RSI for the tail jump.
With success word 0x8000000000000004 the tuple skips the second flush
and passes the saved value pointer to the call at +0x138.

In the named path (serializer +0x1b equal to 1), 0x2d4f10e and
0x2d4f11c supply err_duration followed by cb and byte-swapped qword
bits. Overlapping qword stores with suffix displacement 6 at 0x2d4f19f
and 5 at 0x2d4f293 yield first_err_time and last_err_time after prefix
writes. All three copies reproduce the names. This identifies the value
shape only. RE-009-node115-rmp-funding-error-guard reports the same labels
at another entry. Shared spelling cannot establish that Exchange slot here.

## Reproduce

Test results: Python 3.12.3, Capstone 5.0.7 x86-64 detail mode. From root run

```sh
p=research/work-items/RE-015-spot-mark-callers-115
python3 "$p/pair-and-scalar/replay.py" | cmp - "$p/pair-and-scalar/raw.log"
python3 "$p/tuple-consumers/replay.py" | cmp - "$p/tuple-consumers/offline.log"
```

Runtime logs: offline.log contains half-open ranges, file offsets, SHA-256,
one full decode per role, all external transfers for remaining copies and
nine rejected single-bit name mutations. No captured execution. All 21
ranges decode fully. The three 78-byte marker bodies are raw identical.
The other four roles agree within role only after masking the final four
bytes of E8 calls, external E9 jumps and FF15 RIP displacements. Every
FF15 resolves to 0x64df4a0, whose R_X86_64_RELATIVE record has addend
0x635de30. This binds the slot statically without assuming runtime state.

No compiled Rust comparison or registration requested. Indirect incoming
edges, finalizers, allocation behavior, exception paths and other child
semantics remain open. No gate change. Next trace the owners of the three
duration tuples to distinguish their map from other uses of the same labels.

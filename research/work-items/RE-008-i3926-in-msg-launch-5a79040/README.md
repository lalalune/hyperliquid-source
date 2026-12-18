# RE-008 #3926 — How is the inbound forwarding worker constructed?

Consensus, Linux x86-64 node #115, ELF VAs in `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference 1ea4c907f5 plus the [in_msg destructor](../RE-008-i3926-in-msg-drop-5a5ba50).
One new complete FDE [0x5a79040,0x5a79378). No gate change.

## Observations

0x2af28dd calls this routine through RELATIVE slot 0x64e74b0. The
caller contains the server.rs 83:40 Location. The routine first
requests 0x820 bytes and zeros the last 32. It sets up a 0x200-byte
channel value with 128-byte alignment and a separate 24-byte allocation
initialized to 1, 1, 0. Both reference counts are incremented.

At 0x5a7919f it constructs a 32-byte result at rsp+0x60. From
0x5a791be it copies the two input values of 32 and 80 bytes into a
capture at rsp+0x80. A 40-byte suffix holds the channel pointer,
shared allocation, address of `forwarded in msg` at 0x455280, length
16 and value 5000. The 32-byte result omits the last word. It is
returned only after the following call.

At 0x5a79242 it requests 152 bytes. The copy at 0x5a79269 moves the
capture to that allocation. At 0x5a79285 it calls through 0x64e1750
to 0x15d63c0 with `in_msg forwarder` at 0x455570, length 16, the box
and table 0x64b8df8. The table resolves to drop 0x5a5ba50, size 152,
alignment 8 and callback 0x5a35480.

| Edge | Landing pad | Values released on the exceptional path |
| --- | --- | --- |
| 0x5a792b8 | 0x5a79357 | Both original inputs |
| 0x5a792ca | 0x5a7933f | Stack ArcInner, then inputs |
| 0x5a792dc | 0x5a7931d | Receiver and sender, then inputs |
| 0x5a792ee | 0x5a792fb | Capture, then result |
| 0x5a79285 | 0x5a792f6 | Result only |

These are static LSDA and call edges. Runtime OOM behavior is open.

## Reconstruction and comparison

The MIT [probe](server.rs) builds an unbounded Task channel using
Tokio 1.53.1 and batch 17 layouts. A separate inline launch function
boxes a move closure. Its body only borrows the captures. The named
submission function is an opaque external. The output types, shared
counter and launch semantics are inferred. The downstream use of
5000 remains open.

[bodies.bin](bodies.bin) contains the untouched 824-byte STT_FUNC.
[census.json](census.json) records 737 raw equal and 720/720 outside
15 GOTPCREL, eight PLT32 and three PC32 fields. All are four bytes
with addend -4. The labels share an object section with distinct
symbol offsets 0 and 16. They bind individually to the target strings.
The verifier checks both label contents and both table relocations
in the object and link. The closure drop pointer also resolves to the
local call from box cleanup. Binding fields to observed target
destinations predicts all bytes. No relaxation mask is used.

[offline.log](offline.log) includes symbol roles, destination checks,
hashes, raw differences, CIE digest, CFA, LSDA and twelve sites.
Object and link match the checked target unwind. Flipping one bit in
each byte fails comparison or edge validation. Both one-byte extent
changes fail. Changing 5000 to 5001 changes only offset 510 outside
relocations. Four codegen units preserve the raw body but add four
trailing zero bytes to the CFA program.

The linked comparison stops at helper boundaries. The call shim is
39 versus 2760 bytes, drop 290 versus 123, counted input 137 versus 84,
receiver 80 versus 482, sender 80 versus 171, ArcInner 197 versus 209
and Links 267 versus 240. Separate matches do not establish joint code
generation. The allocator, submission helper, callback implementation
and whole-ELF layout remain outside this result.

## Reproduce

Linux x86-64, rustc 1.95.0, LLVM 22.1.2, Python 3.12.3, Capstone 5.0.7
and pyelftools 0.33. Run at repository root. [build.sh](build.sh) uses
locked offline dependencies and experimental compiler settings. The
static inspection link permits unresolved allocator and submission
symbols. No captured or built code is executed.

```sh
set -eu
p=research/work-items/RE-008-i3926-in-msg-launch-5a79040
(cd "$p" && sha256sum -c MANIFEST.sha256)
for n in 1 2; do
    d=work/in-msg-launch-5a79040-$n
    bash "$p/build.sh" "$d"
    python3 -B "$p/census.py" "$d" >"$d/replay.log"
    cmp "$p/offline.log" "$d/replay.log"
done
objdump -d -Mintel --start-address=0x5a79040 --stop-address=0x5a79378 artifacts/node/115/hl-node
```

## Cross-component check

The coordinator rejected overlapping capture registrations. The
[transport comparison](../RE-012-i3911-forward-capture) in b6a4d42941
owns the sole 0x5a5ba50 window. Its 123 compiled bytes match the
independent consensus capture byte for byte. The consensus packet
remains supporting evidence. The original 128-byte negative remains
unchanged. On bc3e54805f the earlier regression test blocked verification
by rejecting even the transport registration. Its additional case now
requires exactly that transport window, full extent, evidence path,
digest and equality with the separately compiled consensus destructor.
All other overlaps still fail. Recheck from the root with
`python3 -B -m unittest tests.test_node115_consensus_composite_drop_5a5ba50`.

# RE-001 #3929 | Which clock starts the consensus RPC deadline?

Node runtime, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base `e558ef9e57044b574eaedf34351c5647cdc0fb97`.
All addresses are linked ELF VAs. Ends are exclusive. Offsets are
relative to the polling object unless a register is named.

The [work-size study](README.md)
left the meaning of 20 at +0x530 open. It is the byte count of
`consensus_handle_rpc`. The duration is five seconds. The second
clock read starts the deadline. The first supplies the baseline
for the elapsed-time calculation when work finishes.

## Evidence

The verifier decodes the FDE [0x5a77350,0x5a7903b) and checks selected
blocks. [Raw examples and results](clock.log) include the two constants,
saved loads, call sites, control mutations and the predicted format text.

| Value | Fresh input | First saved form | Intermediate | Final |
|---|---|---|---|---|
| Name and length | 0x93b64f, 0x14 via R14/R15 | +0x528/+0x530 | +0x1470/+0x1478 | +0xf00/+0xf08 |
| Seconds | 0x4593d0 via XMM0 and RSP+0x18 | +0xa18 from 0x4014000000000000 | +0x1480 | +0x1488 |

At 0x5a77443 and 0x5a77a7f the two reload paths recover both columns
of state. The outer dispatch reads +0x14a0. Its tag 3 reads +0x1498,
whose tag 3 reads +0x1492. The following destinations use signed dword
offsets from each table base.

| Table | Tag 0 | Tag 3 |
|---|---|---|
| 0x9398b0 | 0x5a77392 | 0x5a77411 |
| 0x9398c0 | 0x5a77443 | 0x5a77a52 |
| 0x9398d0 | 0x5a77a7f | 0x5a776bf |

[deadline.py](deadline.py) checks the complete instruction interval
[0x5a774f7,0x5a776ba). Both [clock reads](../RE-002-node115-std-timespec-source/)
pass 1. The first at 0x5a774fc saves RAX/EDX to +0xf10/+0xf18.
Slot 0x64e0f70 binds the [duration conversion](../RE-001-node115-foundation-cadence/)
at 0x15ed960. R13/R12D carry its result into the addition after the
second read at 0x5a77549. The code handles carry above 999999999 ns.
For the fixed integral input and normalized clock there is no nanos
carry. The fallback at 0x5a77585 bypasses the normal deadline stores.

On the ordinary construction path RSP+0x110/+0x118 hold the sum.
The seventh 16-byte lane from RSP+0xb0 puts that pair at RSP+0x1d0.
Two 0x550-byte copies starting at RSP+0x170 and RSP+0x1080 place
the timer at +0xf20 and the pair at +0xf80/+0xf88. The replay checks
the memcpy GLOB_DAT import separately from the local relocations.

## Poll outcomes and inference

* The poll at 0x5a781bd resolves to 0x5ce94c0. Nonzero AL saves
  3/3/3 through the two spilled pointers and BPL. With those tags,
  re-entry at 0x5a776bf reuses the timer storage without repeating
  the two initial reads.
* The work exit at 0x5a77de9 clears EBP. After the shared drop
  at 0x5a781ea this path reloads the first reading, samples again
  at 0x5a783b5 and passes both readings to 0x5c84210.
* Zero AL from the timer reaches that drop with BPL=1. At 0x5a781f8
  the first formatting argument borrows +0xf00. Its thunk 0x5616320
  loads both words. The second thunk 0x5ce9840 supplies the separate
  20-byte literal `deadline has elapsed`. Both tail-call 0x167fa70.
  The format bytes predict `lu::timeout consensus_handle_rpc: deadline has elapsed`.
  The [existing RPC record](../RE-008-i3926-rpc-timeout-record/) uses
  the adjacent 24 bytes at 0x93b663, exactly where the operation name ends.

## Reproduce and limits

From the repository root on macOS arm64 with Python 3.14.5,
Capstone 5.0.7 in x86-64 detail mode and the pinned artifact available:

```sh
p=research/work-items/RE-001-node115-consensus-timeout-chain
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/verify.py" | diff -u "$p/clock.log" -
python3 -B -m unittest discover -s tests -p test_consensus_clock_origin_115.py
```

All 14 single-bit instruction changes are rejected after re-decoding.
Static evidence assumes valid tags, ordinary SysV returns, intact private
spills and the cited helper identities. No execution of the node, whole-poll
reachability proof, observed message, Rust rebuild, byte credit or gate
change. Next resolve the fallback timer fields produced by 0x5cf1ee0.

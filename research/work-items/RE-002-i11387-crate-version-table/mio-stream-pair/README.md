# RE-002 #11387 · Mio UnixStream pair and exceptional close

Transport, vendored-crates. Static Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base f00aaa6bfb03b4c52d03ea4b3193ee0ce6fe956c. Packet only, non-UI.

## Evidence

[Earlier comparison](../../RE-002-node115-i11387-a/README.md) retained
135 fixed bytes and used a path suffix. [Ownership](../../RE-012-unix-socketpair-result-115/README.md)
left exception actions open. The new [offline log](offline.log) gives the
full 175-byte FDE at ELF VA [0x475b160,0x475b20f), both wrapper
relocations and the 20-byte compiler LSDA at 0x34d5fc.

The locked Mio 1.2.5 stream wrapper loads type 1 and tail jumps via PLT32
to the definition with std stream.rs 707:61. The type 2 datagram wrapper
targets a different symbol with identical machine code but datagram.rs
976:63. Only the former matches the caller's immediate before 0x5cfced2
and all 24 Location bytes plus the RELATIVE pointee's 85 path bytes,
including the compiler revision. No wrapper FDE credit.

All ten disp32 fields are computed with addend -4. At the recorded placements
175/175 bytes agree without masking. Data positions and the existing
expect_failed placement are conditional. Its GOT writer is checked, its
body remains open. Dynamic imports describe ELF requirements only.

LSDA ff ff 01 10 gives no explicit landing pad base or type
table and a 16-byte ULEB call-site table. The intervals relative to the
function are [0,129), [129,154), [154,175). Only the middle has a
landing pad, +156, action zero. Thus the +123 expect call has no local
cleanup. The +148 expect call can unwind through close at +161 on the
saved first fd and resume at +170. The entire table agrees. An initial
check incorrectly put the first call at +129, which is the next LEA.

## Replay

From repo root with the FDE TSV and authenticated node, run twice in
the Linux environment identified in the log. Each invocation uses a
fresh Cargo release target, src/hl-node/Cargo.lock and the sibling
mio-tcp-imports/replay.py build and relocation functions. Mio retains
its vendored MIT license. No captured program execution.

```sh
d=research/work-items/RE-002-i11387-crate-version-table/mio-stream-pair
python3 -B "$d/replay.py" >work/pair.log
cmp work/pair.log "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Two fresh logs agreed. Endpoint and field flips and an LSDA flip fail
equality. No new denominator or gate requested. The result cannot
distinguish all Mio releases. Next test the Tokio signal initializer
behind the direct caller against the integrated feature selection.

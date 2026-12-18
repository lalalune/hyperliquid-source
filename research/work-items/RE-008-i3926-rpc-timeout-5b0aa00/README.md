# RE-008 #3926 consensus RPC future cancellation at 0x5b0aa00

Does a Tokio timeout inside a boxed future reproduce the previously opaque
element cleanup of the RPC vector? Static Linux x86-64 node #115 analysis.
Target artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 5af6fd5a21 plus the RE-008-i3926-rpc-queue-5a44eb0 packet.
Only [0x5b0aa00,0x5b0ab01) is newly registered. No gate change.

## Evidence

All coordinates are ELF virtual addresses. Full .eh_frame FDE ranges and
direct operands are checked in census.py. The verifier replays the queue
packet's attribution via [0x5a79730,0x5a7b155), including references to
node/src/consensus/rpc.rs 218:31 and node/src/consensus/server.rs 481:22.
Calls from 0x594eac8, 0x5a44ee8 and 0x5b15af8 all reach 0x5b0aa00, as does
the single boxed cleanup at 0x5b133d7. All four use the same rebuilt
destructor symbol. The container releases 0x2a00 bytes per element.

The outer tag at +0x29f8 must equal 3. With +0x29c8 zero, cleanup tail-calls
0x5b279e0 at +0x70. With +0x29c8 equal to 3, +0x29c2 selects between an
initial call at +0xe30 (zero) and a suspended call at +0x1c38 (three).
All other tested states return. Only the last path releases the handle at
+0x1bc8 and drops the timer at +0x1bd8. On unwind from the suspended call,
0x5b1cf40 drops the sleep starting at +0x1bc8. Unwind from either handle
release instead goes directly to timer cleanup. The flag at +0x29c1 is
cleared on the normal and exceptional paths through this suspended state.
See offline.log for symbolic bindings, raw differences and LSDA sites.

## Implementation and comparison

timeout.rs is an independent MIT layout probe using Tokio 1.53.1 timeout.
Nested async functions move the same Call through three ownership positions.
This gives a plausible timeout interpretation, conditional on the opaque
0xd88-byte Call and trailing storage. Their types, values, actual timeout
duration and poll behavior remain unknown. The probe compares generated
drop glue only. It does not implement a network operation.

The complete 257-byte object symbol has 221 raw-equal bytes, 209/209 equal
outside twelve four-byte PLT32 and GOTPCREL fields with addend -4. No other
masks. bodies.bin stores the unmodified object body. census.json records
hashes, field offsets and destinations. Conditional placement predicts every
target byte. Object and linked unwind comparisons include CFA and LSDA.

The same build reproduces three 236-byte placements of the vector destructor
and the 62-byte Box drop, plus Sleep at 0x5b1cf40 (96 bytes), Option<Timer>
at 0x5b245b0 (136) and scheduler Handle at 0x5b1f940 (43), each with
relocation and unwind checks. Those comparisons supply no extra coverage.
The two handle paths keep distinct Arc slow releases through 0x64dfdc8 and
0x64dfdb8. Their RELATIVE destinations are 0x5ce8da0 and 0x5ce86d0.
TimerEntry drop goes through 0x64dfe40 to 0x5ceafd0. Separate checks cover
allocator, panic and resume slots. The full bodies behind those slots,
data and vtable identity, original compiler settings and final link remain
open. The 45-byte Call destructor stands in for the 1,284-byte 0x5b279e0.
Next test its three-way dispatch at +0x1b8 against the RPC cleanup paths.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33 and rustc 1.95.0 (59807616e, LLVM 22.1.2), use fresh
directories. build.sh checks the src/net-utils lock hash and builds its
channels feature offline. The probe reuses the allocator adapter in
RE-008-node115-consensus-identity-batch-18/source/channels.rs and allows
unresolved allocator imports for static linking. Nothing captured or
rebuilt is run as a node. Initial capture used census.py with --record.

```sh
set -eu
p=research/work-items/RE-008-i3926-rpc-timeout-5b0aa00
(cd "$p" && sha256sum -c MANIFEST.sha256)
for i in 1 2; do
    d=work/rpc-timeout-5b0aa00-$i
    bash "$p/build.sh" "$d"
    python3 -B "$p/census.py" "$d" >"$d/result.log"
    cmp "$p/offline.log" "$d/result.log"
    sha256sum "$d/probe/main.o" "$d/result.log"
done
objdump -d -Mintel --start-address=0x5b0aa00 --stop-address=0x5b0ab01 artifacts/node/115/hl-node
```

Both builds gave object 483dcd08c6347cf8e4a54c5311f6e51b134fa3ee5591b6dce7a0ff318a906d49
and log b0604996fa0dc00c0156765dab321228a6e2b4858bf057dd78b0179bbb329f45.
Increasing the trailing storage by one word changes RPC offsets 7 and 8 and
Box offsets 13 and 39. Removing one tuple owner preserves Box text but adds
four trailing zero bytes to its CFA. Each measured function also rejects
both extent mutations and one bit flip at every byte via the comparison
or the decoded destination check.

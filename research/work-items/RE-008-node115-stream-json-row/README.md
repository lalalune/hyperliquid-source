# RE-008 #3926 · Does the incoming TCP stream row expose the initial tuple state?

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 99ca2fd252. Static study of the foundation writer used by
consensus. ELF VAs, ends exclusive. **Unequal extent, no new window or
gate change.**

## Observations

The producer references `Incoming tcp stream` at 0x5a777ae, then calls
0x4e3eed0 at 0x5a777dc. At 0x4e3f05d this writer calls the complete
.text FDE **0x50e5ae0..0x50e5fbb**. See the earlier
[socket element](../RE-008-node115-stream-socket-element/README.md)
for the transfer and slice-length evidence. Its two candidate puts
measured 1,178 and 1,035 bytes. This build keeps the socket shared and
uses a distinct label type to inline the first string independently.

The inferred JSON is a timestamp and a nested three-element array,
followed by LF. The inner elements are the label, a hex string from
32 bytes and the socket address. The timestamp call goes to 0x4fcd860.
The label and hex field each call 0x50a3510. At 0x50e5c75 the hex call
uses slot 0x64e4d08 → 0x2eabb50 with a 66-byte destination and R8D zero.
The socket call at 0x50e5cdf goes to 0x51148e0 with row offset 64.
There are two closing brackets on the ordinary nonempty path. LF is
written at 0x50e5dcd before the line call at 0x50e5de3 to 0x14c37f0.
The meaning of the 32 bytes and original application types remain open.

## Comparison and interpretation

[stream.rs](stream.rs) adapts the MIT socket probe. [build.sh](build.sh)
uses the locked RE-012 tuple workspace and the
[RPC counter build](../RE-008-node115-rpc-store-counters/README.md).
Only scratch copies get the socket inlining and collect_str boundary.
The model uses O3, PIE, checked overflow, jemalloc, one node codegen unit
and ThinLTO. The second socket user is a compilation control. Two rustc
builds and links sharing the locked dependencies agree.

[check.py](check.py) compares 292 decoded instructions on each side.
The full Rust STT_FUNC is 1,245 bytes against 1,243 in #115. There is
no aligned byte score or padding. All 27 four-byte PC32, PLT32 and
GOTPCREL fields have addend −4. The verifier checks symbol roles, zero
placeholders and target endpoints computed from the signed displacement
and next PC. It checks internal branch destinations by instruction
index and records the exact residuals in [offline.log](offline.log).

* At +0xdd the target stores zero at rsp+32. The compiler stores a
  little-endian word 0x0100 there. The extra byte at rsp+33 is overwritten
  with 2 at 0x50e5c40. The verifier follows all 50 intervening normal-path
  instructions including three reserve detours. No instruction reads
  that byte. The only calls are reserve and label escape, with separate
  vector and label storage. This assumes valid non-aliasing arguments
  and that these helpers respect their boundaries. The extra byte cannot
  influence the subsequent socket call under those assumptions.
* The compiler computes R15+32 before the four comma-write instructions
  at 0x50e5c2b..0x50e5c3c. The target computes it immediately after them.
  LEA writes RDX without changing flags. The four instructions use
  neither RDX nor R15. The reserve return at 0x50e5e99 rejoins at the
  start of the corresponding block in both builds.
* The non-returning allocation failure block moves from target +0x488
  to compiler +0x316. The incoming zero check and error endpoint agree.
  The CIE matches excluding personality displacement. CFI has a two-byte
  advance difference. The exception tables differ in ranges and encoding
  but all 25 calls have corresponding landing pads or no local cleanup.

The replay also compares the timestamp, Display and write adapters,
io::Error drop, socket element, socket display adapters, buffer and
error methods and escape helper using the two earlier verifiers.
Counting escape once gives 15 distinct bodies, 2,406 bytes placed
exactly with 72 fields. Outside-lane callees are dependency checks
only. No new credit. Location suffixes and coordinates agree where
checked, with differing path prefixes. Hex internals, allocator,
vector growth, sink, panic and underlying formatting implementations
are not closed here. Whole-section unwind and ELF identity remain open.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, LLVM 22.1.2,
Python 3.12, pyelftools 0.33, Capstone 5.0.7 and offline Cargo inputs.
Only build and static inspection are used. No executable under study runs.

```sh
p=research/work-items/RE-008-node115-stream-json-row
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2021 --check "$p/stream.rs"
bash "$p/build.sh" >work/stream-json-replay.log
cmp "$p/offline.log" work/stream-json-replay.log
```

The 31-byte control passes 64 and 31 to hex and gives a 1,238-byte
row. The verifier rejects it, both one-byte extent changes and mutations
to the state writes, key offset, lengths, socket call, LF, reserve rejoin
and allocation failure endpoint. Next, can the optimizer eliminate the
initial state write while preserving the socket element boundary?

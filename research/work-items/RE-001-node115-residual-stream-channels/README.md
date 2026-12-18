# RE-001 #3929 | Metered channels in the unowned residual

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree feaa4e91e0. Static ELF VAs with exclusive ends.
The question is whether one metered unbounded queue model explains
both the delayed stream builders and the seven fixed-limit constructors
left unmatched in [the earlier comparison](../RE-008-node115-server-queues/README.md).

## Observations and attribution

Each function returns 72 bytes. Both halves receive the same channel
pointer, counter pointer and string slice. Only the first half receives
the additional word at +32. The first seven store 5000 directly. The
other four store the fourth argument, with 5000 supplied by the callers
checked here. The first allocation is followed by 32 zero bytes at the
end of the block. The next allocation requests 512 bytes with flag 7,
then the last requests 24 bytes. Both shared objects start with counts
of one, and a locked increment checks for overflow on each clone.

| Start | End | Caller label or inferred role | Block | Item |
| --- | --- | --- | ---: | ---: |
| 0x2cee240 | 0x2cee442 | external tx | 800 | 24 |
| 0x2cee450 | 0x2cee652 | override fraction | 288 | 8 |
| 0x2cee660 | 0x2cee862 | execution state and nv stream execution state | 5664 | 176 |
| 0x2cee870 | 0x2ceea72 | in msg | 2080 | 64 |
| 0x2ceea80 | 0x2ceec82 | abci digest | 1312 | 40 |
| 0x2ceec90 | 0x2ceee92 | out msg | 12064 | 376 |
| 0x2ceeea0 | 0x2cef0a2 | l1 hash | 1312 | 40 |
| 0x2cef0b0 | 0x2cef2b5 | node_stream_connection, direct | 288 | 8 |
| 0x2cef2c0 | 0x2cef4c5 | node_stream_connection, timed | 800 | 24 |
| 0x2cef4d0 | 0x2cef6d5 | client block or tx, timed | 1056 | 32 |
| 0x2cef6e0 | 0x2cef8e5 | client block or tx, direct and nv stream client block or tx | 544 | 16 |

The checker decodes 22 calls from containing FDEs and four calls into the
two builders. The consensus server pair 0x2af0660 and 0x2cbbbe0 supplies
the seven labels in each copy. Sites 0x2af5417 and 0x2cc1890 also use
0x2cee660. The replay paths at 0x2af53aa and 0x2cc1827 use 0x2cef6e0.
The two builders 0x2e06ac0 and 0x2e06e40 each call the timed constructor
at +0x33 and the direct one at +0x92. Their vtable references lead through
0x6451ab8 and 0x6451ad8 to polls 0x2e075f0 and 0x2e071c0. Both cite
`node/src/channel.rs` line 20 column 33 through 0x6451b10. They call
send at 0x2cee110 and 0x2ced920 respectively. These paths agree with
[the forwarder study](../RE-008-lu-unfold-channel-115/README.md).

I assign the constructors to transport, following the
[net_utils channel model](../RE-012-node115-channel-forwarder-workers/probe/net_utils/src/channel.rs)
and the transport entries for both sends. The metering, name and
limit fields are first-party work around Tokio. The caller's source
location identifies the worker. It does not prove the constructor's
original path. The item sizes follow from 32 slots plus 32 bytes of
metadata in Tokio. The extra 16 bytes agree with a 12-byte timestamp
and alignment. Item types, the meaning of the limit, the counter type
and original source names remain inferred.

## Compiler experiment

[channels.rs](channels.rs) roots a pair of Rust constructors and users
of the sender and receiver drops. The server build uses the repository's
batch 17 message layouts and LLVM import limit 500. The stream build uses
one and two pointer layouts with an inline threshold of 800. These are
probe settings. Neither claims the release build flags.

With stock Tokio 1.53.1 the four stream objects are 484 bytes each.
The seven server objects have the right length but differ in 32 bytes
each outside RELA, including branches to allocation failures. The
[build](build.sh) checks the locked archive hash and changes only the
expression in a temporary MIT-licensed Tokio copy that calls
`handle_alloc_error` on a failed block allocation. A local typed function
pointer invokes that same handler with the same Layout. This changes
the compiler's branch hint and cold code placement. No custom IR,
assembly, byte edits or target-derived placement enter the build.
This is a source-level code generation hypothesis. It does not establish
a private Tokio fork. An earlier separate helper probe retained a distinct
GOT symbol for the handler and was discarded.

The adapted objects put channel and counter failures before the trap
and the block failure after it. The seven fixed constructors use failure
offsets +0x18e, +0x1a0 and +0x1b2, and the four variable ones use
+0x191, +0x1a3 and +0x1b5. Each call now uses the same handler symbol.
Two builds agree on all eleven compiler functions and their RELAs,
FDEs and exception tables.

## Comparison and gaps

[bodies.bin](bodies.bin) contains the unchanged STT_FUNC bytes.
[comparison.json](comparison.json) retains source and target hashes,
call instructions, helper measurements, baseline bytes, differences,
unwind bytes and 143 displacement records. Across 11 complete S3 rows,
5,100 of 5,666 bytes agree raw. All 5,094 bytes outside 572 bytes of
four-byte GOTPCREL or PLT32 fields agree. Each RELA has addend -4 and
each target operand must land at the specified slot or direct address.
GOT relative bindings, memcpy and unwind import names are checked.
All CFI bytes beyond the FDE placement fields and all eleven 52-byte
LSDAs agree. Tests reject a one-byte truncation, a shifted VA, each
individual byte with its low bit flipped and all cross-function swaps.

The two 40-byte cases have equal pre-link code but distinct compiled
symbols, receiver and sender RELAs, target FDEs and caller labels. They
share the ArcInner cleanup 0x2c8f050. The Words and tuple stand-ins
follow the earlier model. Calling them in the opposite order would
fail the recorded cleanup bindings. The original Rust types cannot be
identified from these bytes alone.

No helper credit. The receiver and sender drops differ in size. ArcInner
controls at 0x2c8dca0, 0x2c8ae20 and 0x2c8f050 agree outside RELA but
their callees remain unchecked here. Seven other ArcInner bodies differ
in size. Allocator and import implementations, personality resolution,
the rest of the vtables, indirect callers and whole-program layout remain
open. No raw-equal bodies, runtime claim or gate change. Next, test the
short receiver drops using separately rooted channel close and drain paths.

## Reproduce

From the repository root on Linux x86-64 with Rust and Cargo 1.95.0,
Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7. Only the locked
dependency fetch needs network access. No target or probe is executed.

```sh
p=research/work-items/RE-001-node115-residual-stream-channels
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-008-node115-consensus-links-drop-bytes/Cargo.toml
bash "$p/build.sh" work/replay-stream-channels
python3 "$p/check.py" work/replay-stream-channels
objdump -d -Mintel --start-address=0x2cee240 --stop-address=0x2cef8e5 artifacts/node/115/hl-node
objdump -drC work/replay-stream-channels/first/channels.channels*.rcgu.o
```

For registration use the same checker with `--register`, then `make catalogue`.

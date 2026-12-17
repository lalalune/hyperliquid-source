# RE-012 #3927 · Repeated queue connection failure through greeting recovery

Node-runtime Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 767b018d9e383137547e8032481b41516ccd5719. Independent MIT Rust
in src/node115-peer-queue/connect/registration/deadline/retry.rs.

## Evidence

Change types: non-ui

Proof of change: [Socket completion](../socket-completion/) stopped at
the zero-word fallback or conversion input. The caller now uses both
outcomes to enter the same [delay](../retry-delay/) repeatedly and
routes successful reconnection into [greeting](../greeting-send/).

On the queue's exhausted single-address path (see [ownership](../connect-ownership/)),
0x2b78581 saves R13. Zero at 0x2b78415 selects kind 20 and 32 bytes
at 0x457be0. Slot 0x64e0750 resolves to 0x5c700a0, which allocates
and copies that message, stores the kind byte at +16 and increments
the result pointer. Rust owns the text but leaves the encoding opaque.
The returned word or original nonzero R13 enters 0x2a026d0. The
converted result travels via R14 to output+8 with tag 2. Tag 3
instead leaves the operation pending. The caller copies 152 bytes
to +0xb0 and branches on 2. Its diagnostic arguments reference
the original address at +0x70 and saved error from +0xb8. The normal
path through 0x2b68245 drops the error indirectly at 0x2b6827f before
jumping to 0x2b68b26. No additional stream close on that branch.

Runtime logs: offline.log contains tool versions, hashes, selected ELF
VA disassembly (file offset VA minus 4096), identity-mapped literal data,
GOT resolutions and Rust traces. E C R are deregister, close, release.
G requests SO_ERROR. W precedes a little-endian word, otherwise the
kind byte precedes the copied message. Address and big-endian port
reach reporting before D (converted error drop), little-endian delay
seconds and the new socket address. Final success emits greeting and
original deadline seconds.

Test results: Both profiles passed 1280 traces spanning all first bytes
and five readiness errors, each followed by SO_ERROR 111 then success.
Pending bypassed conversion. Rejected 28 instruction mutations. The
15360-case delay replay changed only the edited source hash. 33 tests
per profile and strict Clippy passed. Initial make verify passed.
Shared catalogue check reported stale research/catalogue/byte-coverage.json.

## Replay from repository root at this revision

~~~sh
p=research/work-items/RE-012-node115-peer-response-queue
q=$p/reconnect-result
python3 -B "$q/check.py" | sed 's/ *$//' | diff - "$q/offline.log"
bash "$p/draw/test.sh" | diff - "$q/test.log"
cargo clippy --manifest-path src/node115-peer-queue/Cargo.toml --locked --offline --all-targets -- -D warnings
python3 -B "$p/retry-delay/check.py" | sed 's/ *$//' | diff -U0 "$p/retry-delay/offline.log" - | tail -n+3 | diff - "$q/replay.diff"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

Static offline only. Assumes normal allocation, conversion, logging and
cleanup. Callbacks abstract error internals, formatting and I/O. Synthetic
words exercise branch predicates only. No target execution, compiler
placement or gate. Next follow pending tag 3 through outer expiry and
registered socket cancellation at 0x2caaf60.

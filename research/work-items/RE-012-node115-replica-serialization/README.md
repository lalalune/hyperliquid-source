# RE-012 — How does a replica record become a shared stream message?

Component `node-runtime`. Linux x86-64 node #115,
`artifacts/node/115/hl-node`, 105,896,032 bytes, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`.
Coordinates are hexadecimal linked VAs with exclusive ends.

## Evidence

Change types: non-ui

Proof of change: [replica.rs](../../../src/node-runtime/src/stream_msg/replica.rs)
adds a typed MessagePack writer for the three-field archive record and
the six-field block. The API accepts typed bundle and response serializers
and shares an owned byte vector. The original pre-encoded interface in
[stream_msg.rs](../../../src/node-runtime/src/stream_msg.rs) remains available.
[Tests](../../../src/node-runtime/tests/replica_msgpack.rs) compare both,
track ownership through clone and drop, and interrupt partially written
bundles and responses independently. Neither error yields a message.

Test results and runtime logs: [validation.txt](validation.txt) records the
offline builds, comparison, Rust output, focused Python results and the
outstanding full-suite failures. No original code was executed. Inputs
are synthetic. No keys, chain operations or external connections.
[records.json](records.json) retains raw target bytes, file offsets, source
symbols, FDEs, raw differences, operand bindings and unmatched helper bytes.
[rebuilt.hex](rebuilt.hex) contains complete compiler FUNCs in record order.

## Observations

The caller at 5a6ef3b takes a record at rsp+290 and calls via 64eb2d0.
At 4e09ab0..4e09bff the writer initializes an empty vector and a serializer
with depth 1024 and named fields enabled. It calls 4d6d890 at 4e09af5.
The [original 11-function evidence](../RE-012-node115-artifact-and-stream-msg/)
is rechecked, including every key, the map/array selection and integer
and nil writes. The producer treats 8000000000000004 as success. It
allocates 40 bytes through 64df480, initializes both counts to one and
moves capacity, pointer and length to offsets 16, 24 and 32 in decimal.
The allocation failure call passes alignment 8 and size 40.

On encode failure the writer frees a partial allocation if its capacity
is nonzero. It passes the 24-byte error with table 649cc58 to the unwrap
failure helper and the panic location is node/src/stream_msg.rs:43:48.
During unwind it invokes 4df4c50..4df4c96. Tag zero, encoded with the
high bit set, releases an I/O error at +16. Tags 1 through 3 have no
owned buffer. The string case frees a nonempty allocation.

Debug at 4e00bf0..4e00f0c maps the five signed offsets at 91589c to
InvalidValueWrite, UnknownLength, InvalidDataModel, DepthLimitExceeded
and Syntax. The comparison checks the switch addends, five names,
punctuation, repeated calls to each payload formatter and the Write
table at 64078f8 used by the pretty-print branches. Original and rebuilt
file and line values differ.

## Compilation and controls

The [runtime root](probe.rs) uses u64 bundles and a vector of u64
responses to keep the nested types explicit. It exposes a separately
owned I/O error, so the encoder error calls a shared drop function.
Both builds reproduce the writer and error destructor. The [isolated
dependency root](format.rs) exercises the same rmp-serde encoder with
already formatted strings and reproduces the Debug function. Its
independent code generation matters for attribution.

| Function | Classification | Bytes | Equal raw | Equal outside relocation fields |
| --- | --- | ---: | ---: | ---: |
| 4e09ab0 | Runtime | 335 | 287 | 287/287 |
| 4df4c50 | Core drop glue | 70 | 62 | 62/62 |
| 4e00bf0 | rmp-serde 1.3.0 | 796 | 711 | 704/704 |

All comparisons use matching complete native FDE and Rust FUNC extents.
Only the emitted PC32, PLT32 and GOTPCREL four-byte fields with addend -4
are masked. One-bit changes at 1,053 ordinary offsets fail comparison.
Changes at all 148 relocation bytes fail destination checks. The stream
controls truncate a record, change the first map header, change the last
payload byte and append a short prefix. The [typed fixtures](frames.rs)
produce exactly the frozen 88-record msgpack-python 1.1.2 digest across
3,395,536 payload bytes. Four-byte little-endian lengths delimit the
offline observations only. Inputs include the 15/16 and 65535/65536
array boundaries, unsigned integer limits, four fractional precisions
and absent or present responses.

## Reproduce

Run from the repository root with the locked allocator dependency cached
locally. The recorded run set DEPS_DIR to the independent locked
allocator release directory from the CLI packet. Omit it to rebuild that
dependency. The runtime builds with an empty Cargo registry.

```bash
p=research/work-items/RE-012-node115-replica-serialization
d=work/runtime-gossip-115
for n in 49 50; do CARGO_BUILD_JOBS=2 bash "$p/build.sh" "$d/build$n"; done
python3 -B "$p/verify.py" "$d"/build{49,50}
RUSTDOC="$(rustup which --toolchain 1.95.0 rustdoc)" cargo +1.95.0 test --locked --offline --manifest-path src/node-runtime/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Limits

In the integrated build the inner serialization function is 1,099 bytes
versus 828, Debug is 652 versus 796 and the nested I/O destructor is 173
versus 209. With a single probe codegen unit the writer was 228 bytes
because the named serializer call stayed out of line. In the dependency
build the InvalidValueWrite reference formatter is 320 versus 326.
The logical time fields, exact bundle and response types, allocation
and unwind implementations, subscriber scheduling, data identity and
linked binary remain open. No full-component gate is requested. The
next question is how the ABCI latency sampler handles timestamp and
window boundaries at 51c9a70.

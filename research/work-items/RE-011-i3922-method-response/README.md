# RE-011 · #3922 · Two remaining EVM RPC MethodResponse encoders

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `f00aaa6bfb`. These complete FDEs are in the
[evm-rpc inventory](../RE-011-i3922-evm-rpc-function-inventory/inventory.tsv) as
library code. The foundation registration `node115-unit-sweep-17019e0`
already covers the B256 encoder. This packet retains its comparison and
only registers the second encoder as a `vendored-crates` dependency.
No gate change.

## Evidence

All addresses are link-time virtual addresses with exclusive ends. The calls are
`E8 rel32` in the already compared
[write-forwarder](../RE-011-node115-evm-rpc-identity-batch-10/)
and [fee-history](../RE-011-i3922-jsonrpsee-server-glue/) polls.

| Method | Caller FDE and call site | MethodResponse::response | Response::serialize |
| --- | --- | --- | --- |
| eth_sendRawTransaction | `0x16b3dd0` at `0x16b4324` | `0x17019e0..0x17023a5` | `0x1767c80` |
| eth_feeHistory | `0x2d0bee0` at `0x2d0cb3e` | `0x22d7a70..0x22d84d4` | `0x260b360` |

Both bodies allocate an initial 128-byte writer buffer and pass the requested
size limit through to the bounded writer. Success converts its bytes to a
`RawValue`. A writer I/O error constructs a response with code −32008 and the
configured maximum in its error data. Other serialization errors produce
−32603. Both paths retain the request id. The failed-result discriminant and
these codes are visible as packed immediates at offsets `0x59b`, `0x4a5` for
the hash and `0x5fd`, `0x504` for fees. Both objects reproduce the two error
messages, the tracing and assertion literals, and the Rust Location lines and
columns 194:46, 199:5, 211:8, 224:8 of `server/method_response.rs`.

## Implementation and comparison

The probes use published jsonrpsee-core 0.26.1 and the locked Rust harnesses
below. They supply compilation contexts for the generic encoder. Their model
handlers and codegen partitioning do not establish how the node computes
transaction hashes or fee history.

* [hash.patch](hash.patch) applies only to the Cargo files of
  [server glue](../RE-011-i3922-jsonrpsee-server-glue/harness/).
  The unmodified tracing 0.1.44 build did not give this body. The match uses
  tracing 0.1.41 with log, tracing-core 0.1.34 and log's max_level_off.
  The 18-unit probe selects the B256 method through relocation 2131 of its
  3,109-byte storage-at closure, avoiding ambiguity among same-shape responses.
  The node's serializer calls the [Cow of FixedBytes<32> map writer](../RE-011-i3922-evm-rpc-server-macro/)
  at `0x173dc60`. The closure is a type witness, distinct from the node caller.
* [fees.patch](fees.patch) uses the four-unit
  [method-response probe](../RE-001-node115-method-response/harness/).
  Keeping a cloned FeeHistory in server state produces a 2,550-byte encoder.
  Constructing the reply in the method instead yields 2,660 bytes. In this
  build the normal paths call `drop_in_place<ResponsePayload<FeeHistory>>`
  at `0x22fb1b0` directly. Cleanup retains the outer `Response<FeeHistory>`
  drop at `0x22f9780`. The two existing [payload](../RE-002-node115-jsonrpsee-feehistory-drop/)
  and [response](../RE-011-i3922-server-glue-unit-sweep/) comparisons corroborate
  these destinations. The type is the actual alloy-rpc-types-eth 2.1.1 type.

| Instance | Bytes | Raw equal | Equal outside relocations | Fields | LSDA bytes | Matches / same-size FDEs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| B256 | 2,501 | 2,256 | 2,217 / 2,217 | 71 | 176 | 1 / 6 |
| FeeHistory | 2,660 | 2,385 | 2,364 / 2,364 | 74 | 164 | 1 / 2 |
| Total | 5,161 | 4,641 | 4,581 / 4,581 | 145 | 340 | 2 / 8 |

[bodies.bin](bodies.bin) contains unlinked compiler output. The 145 masked
fields come from the two ELF RELA tables, all four-byte PC32, PLT32 or
GOTPCREL with addend −4. [records.json](records.json) preserves raw differing
offsets, symbols and the corresponding node destinations. The 41 and 42 symbol
bindings are bijective within their respective builds. The exact LSDA bytes
and all eight jump table entries per body agree. The verifier checks literal
bytes, Rust location suffixes and coordinates, vtable layout and pointer slots,
the memcpy import and _Unwind_Resume PLT target.

## Reproduce

Use Linux x86-64, Python 3 with pyelftools, patch and rustc 1.95.0. Both
probes use opt-level 3, ThinLTO, overflow checks and disabled incremental
compilation. [response_build.py](response_build.py) builds disposable copies
and retains whole post-LTO STT_FUNC sections. Run from the repository root.
The first four lines after setting the packet variable are only needed to
populate a cold Cargo cache. All compilation is locked and offline.

```sh
p=research/work-items/RE-011-i3922-method-response
src=$(mktemp -d)
python3 -B "$p/replay.py" --prepare "$src"
cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu --manifest-path "$src/hash/Cargo.toml"
cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu --manifest-path "$src/fees/Cargo.toml"
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 python3 -B "$p/replay.py" --rebuild --self-test
python3 -B "$p/replay.py" --self-test
python3 -B -m unittest tests.test_evm_rpc_i3922_method_response_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

[compiles.log](compiles.log) records the initial builds and independent
repeats. One interrupted fee dependency build resumed in its isolated target
directory. The first [fresh-directory comparison](rebuild-difference.log)
rejected the B256 result over a numeric ThinLTO module suffix on
`drop_in_place<std::io::Error>`. The verifier retains the original names
and checks bindings within each object before excluding final `.llvm.<digits>`
suffixes from cross-build name comparison. Any resulting name collision
fails verification. No code or data bytes are affected.
[offline.log](offline.log) records the end-to-end rebuild after that change.
The comparisons reject mutated opcodes, extents, masks, symbols, exception
tables, switch entries, literals and locations. The target and the probes
were read statically, with no captured node execution or RPC traffic.

The masked fields bind observed destinations. They do not predict placement
or validate all helper bodies. In particular, the fee probe's 349-byte
serializer differs from the 500-byte target serializer. The latter has a
[separate layout-model comparison](../RE-002-i11389-jsonrpsee-response-p10/).
The next question is which compilation context reproduces that serializer
using the exact FeeHistory type. The thirteen other MethodResponse FDEs in
this group remain registered by the existing method-response packet.

# RE-006 #3911 · Both endpoint getters, 0x4785a10 and 0x4781450, from one build without compiler flags

- Component: `transport`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run. Nothing built is linked or run.
- Toolchain: rustc 1.95.0, opt-level 3, thin LTO, overflow checks, x86-64 Linux. No `-Cllvm-args`.
- Claim: `Compression::get` (0x4785a10, 1,021 bytes) and `Traffic::get` (0x4781450, 1,058 bytes) equal #115 outside relocation fields; their
  unwind records and exception tables are equal. No registry entry and no gate changes here.

## Question

[getter-placement](../RE-012-node115-registry-keys/getter-placement/README.md) matches 0x4785a10 with
`-inline-threshold=205 -inlinehint-threshold=205` and 0x4781450 in another probe, and says that neither probe gives both: the other functions
have 1,024 and 1,055 bytes. What do the flags stand in for?

## Result

**For the modules of the source.** Both getters come out of one build ([records.json](records.json), [results.tsv](results.tsv)).

The three bytes between the two lengths are `mov rax, rbx`, which returns the address of the result. The compiler leaves it out if the function is
local to its unit. #115 has it in `Traffic::get` and not in `Compression::get`, although both are called only from `Stream::new` at 0x4784d00. So

- `Compression::get` is private to the crate and in the unit of its caller, and
- `Traffic::get` is in another unit.

rustc forms units from modules, and the panic Locations of #115 name three: `net_utils/src/tcp/lz4_stats.rs`, `traffic_recorder.rs` and
`tcp_stream.rs`. The harness has these three, private to the crate. `src/net-utils` has both getters in one module, `asynchronous.rs`. Built as it is, without
flags and with 2, 4, 8 or 16 units, it gives 0x4781450 exactly and 0x4785a10 with this one instruction too many (a trial, not part of `verify.py`).

Control ([exported.json](exported.json), built and checked by `--rebuild`): with public modules the compression getter is exported and has 1,024 bytes.

## Limits

- `Stream::new` itself is not matched: the socket is a stand-in with 32 bytes and a drop function.
- The start of the two report tasks is an external function.
- Eight units and twelve unrelated functions are choices of the harness. Other numbers give the same code; the padding at the end of the unwind
  records depends on them.
- The source of the getters is that of `src/net-utils`, divided into modules. Splitting that crate is not done here.
- Relocation fields are not placed here; the earlier packet did that.

## Ready for the registry

The rows are in shards of other workers and are not changed here. The flags can go from the label of 0x4785a10 and from `builds.tsv` of
[the closure](../RE-012-i3911-transport-identity-closure/README.md). With [forward-capture](../RE-006-node115-transport-4of4-dec24-forward-capture/README.md)
and [codec-sampler](../RE-006-node115-transport-4of4-dec24-codec-sampler/README.md), only the three metered sends of that table still need a flag.

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-endpoint-getters
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # both builds twice, about ten seconds
    python3 -m unittest tests/test_transport_4of4_dec24_endpoint_getters_115.py

[offline.log](offline.log) is the output of the second command.

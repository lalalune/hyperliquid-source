# RE-012 / #11361 — Missing EVM archive rows and rejected info queries

This examines the HTTP dispatcher in `hl-node`, integrating `evm-rpc` and
`info-api`. The only binary reference is Linux x86-64 node #115
(`artifacts/node/115/hl-node`), SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The original comparison used `979e2fa219541d989738686f494d3d5c00d0d557`.
The updated implementation applies to `235301406f18926c24928a38a6b54c74c360257e`.
Its qualified interpreter and input evidence files are unchanged.

## Evidence

The two archive reads used to report success on a local height with no EVM
header. One fabricated a block from the consensus digest and gas limit.
The other returned an empty log array if the whole archive was empty.
These outcomes conflict with the following paths. Addresses below are
unrebased ELF virtual addresses with exclusive ends. See
[the disassembly](branches.txt) and [the interpreted cases](range.jsonl).

* The log poll at `0x2a2cb70..0x2a2f0c7` calls the archive range poll at
  `0x2a2dc3c`. Inside `0x2a0acc0..0x2a0b327`, the successful reader branch
  compares R14 with the saved inclusive count at RBX + 0xe0. Equality
  takes `0x2a0b0f5` and writes 0x28. A short or excess result branches
  at `0x2a0b0f3` to discard rows of stride 0x3e0. Even with zero returned
  rows it reaches `0x2a0b12a` to set tag 9. The output byte is stored at
  `0x2a0b14c`. See the [range poll](../RE-011-i3922-store-range/).
* [range_probe.py](range_probe.py) connects the target count check to the
  [existing interpreted log poll](../RE-011-i3922-get-logs-scan/). It
  supplies a synthetic head and archive row count. It interprets
  `0x2a0b0ec..0x2a0b14f` with the saved count, row count, capacity equal
  to row count and synthetic stack, captures drop and free calls, and
  feeds the output tag to the caller. Successful rows have no receipts.
  The actual database read, task scheduling, preceding allocation, and
  drop implementations are outside the slice. Clock, allocation, lookup
  and other poll hooks are inherited from the linked harness. The actual
  #115 executable was never launched.
* Four cases returned -32602 `invalid block range`. The cases were a
  missing genesis, missing tip at 1, explicit 1..=1 with no rows, and
  1..=2 with only row 2. Both controls with complete single-row reads
  at genesis and tip 2 returned a successful empty list. Additional count
  controls with 0, 1 and 2 rows for an expected count of 1 yielded tags
  9, 40, 9. Inverting the conditional jump at `0x2a0b0f3` changed the
  zero-row case to 40. Changing the tag byte at `0x2a0b12c` changed it to
  10. Both mutations are in-memory interpreter inputs.
* For `eth_getBlockByNumber`, the path from `0x2a24880` to `0x2a0b330`
  calls `0x2a0bf50` at `0x2a0b3fa`. An inner reader error at `0x2a0c156`
  becomes output tag 3 with store error 0x27. The converter call at
  `0x2a0b506` uses slot `0x64e2230` targeting `0x1705060`. Reader error
  zero becomes -32603 `invalid block height: N`. Pending sets tag 2 at
  `0x2a0c265` and yields JSON null. [The rerun](verify.log) passed all
  90 [block-number checks](../RE-011-i3922-block-number-missing/), including
  six negative controls, and matched five [converter vectors](../RE-011-i3922-receipt-block-read/convert_vectors.jsonl).
  Three converter mutations changed the results.
* The [paired dispatcher evidence](../RE-012-i11361-pair23-B-api-dispatch/)
  traces the service refusal through 0x39 and response tag 4, which yields
  HTTP 500 with JSON `null`. The [three DEX readers](../RE-015-i3921-dex-refusal-115/)
  and [margin table](../RE-015-i3921-margin-table-refusal-115/) replays
  reproduced all 27 and 55 stored rows and their observation logs. All
  seven and six mutation controls respectively changed the result or
  triggered a rejection.

## Implementation and comparison

The Rust [dispatcher](../../../src/hl-node/src/http_server.rs) now requires
an EVM archive entry for a block number. The [log scan](../../../src/hl-node/src/http_server/evm_rpc_views.rs)
checks chunk completeness even when the archive is empty. The mapping of
an absent local row to the target's successful-but-incomplete read is an
inference. An I/O failure or an archive quota error would take other paths.

The updated baseline's [refusal helper](../../../src/hl-node/src/http_server/refused_writers.rs)
already handles meta, marginTable, clearinghouseState and subAccounts. This
change adds openOrders, frontendOpenOrders and fileSnapshot to the same
HTTP 500 JSON null path. Both order queries use the existing byte-length
and registry lookup rule with an exact `ALL_DEXS` exception. Main is the
only registered DEX in this engine. The path limit applies to both nested
snapshot variants after peer admission. Unrelated local diagnostics and
the vault summary cache are preserved.

The new [archive tests](../../../src/hl-node/src/http_server/archive_tests.rs)
check selectors and full-transaction modes, a digest without an EVM row,
and a checkpoint at L1 height 2 with an executed empty EVM block 1 and
absent rows 0 and 2. The restart assertions compare the block hash with its
index and replay receipts, fees and logs on each side of restoration.
The [query tests](../../../src/hl-node/src/http_server/refusal_tests.rs)
cover refused queries, missing local state and Main success. Five older
integration tests have updated expectations. These Rust tests are intended
for the integrated build. The initial local Rust 1.95.0 build was interrupted during
dependency compilation. The rebased patch received syntax and application checks only. No passing Rust results are
claimed here. The source deltas were checked with `git apply --check` and
parsed with rustfmt. Both new test modules passed rustfmt.

## Reproduce

Run from the repository root. The offline evidence used macOS arm64,
Python 3.12.14, Capstone 5.0.7, Apple LLVM 21.0.0, GNU binutils 2.47.20260726
and the repository interpreter. The node Cargo.lock digest is
`d799a8e5c67587ad49031b4c6e15e3d1fe0d24c40ad43ff8e8c8e36df930d883`.

```sh
p=research/work-items/RE-012-i11361-pair23-A-block-and-refusals
python3 -B "$p/range_probe.py" | cmp - "$p/range.jsonl"
python3 -B research/work-items/RE-011-i3922-block-number-missing/verify.py
for pair in 0x2a0b0ec:0x2a0b14f 0x2a2dc3c:0x2a2dc53 0x2a0b3fa:0x2a0b40b 0x2a0c156:0x2a0c179 0x2a0c265:0x2a0c270 0x2a0b506:0x2a0b518
do
  objdump -d -Mintel --start-address=${pair%:*} --stop-address=${pair#*:} artifacts/node/115/hl-node
done
python3 -B - <<'PY'
import contextlib, importlib.util, io, pathlib, tempfile
for item in ("dex", "margin-table"):
    source = pathlib.Path("research/work-items") / f"RE-015-i3921-{item}-refusal-115"
    spec = importlib.util.spec_from_file_location("replay", source / "replay.py")
    replay = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(replay)
    with tempfile.TemporaryDirectory(dir="work") as tmp, contextlib.redirect_stdout(io.StringIO()) as out:
        replay.HERE = pathlib.Path(tmp)
        replay.main()
        assert (replay.HERE / "vectors.tsv").read_bytes() == (source / "vectors.tsv").read_bytes()
        assert out.getvalue() == (source / "observations.txt").read_text()
PY
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The intended in-process Rust test command is

```sh
CARGO_BUILD_JOBS=1 CARGO_PROFILE_TEST_DEBUG=0 cargo +1.95.0 test --offline --locked \
  --manifest-path src/hl-node/Cargo.toml --lib -- \
  http_server::archive_tests:: http_server::refusal_tests:: --test-threads=1
```

## Results and limitations

The six interpreted log replies agree with the planned error and success
cases. No source-to-target byte windows or normalized masks were used.
Helper, relocation and whole-ELF closure are unmeasured. The inputs are
constructed, and the comparison does not prove synchronization, accepted
HIP-3 replies, all 55 info and 29 EVM payloads, restored call context, or
resource behavior. No milestone or delivery gate is requested. The next
check needs a synchronized checkpoint and recorded EVM headers so the same
queries can be replayed across a restart at the same revision.

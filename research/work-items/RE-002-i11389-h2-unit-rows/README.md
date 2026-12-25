# RE-002: two h2 connection loops and one jsonrpsee function of #11389 rebuilt (38,662 bytes)

- Component ID: foundation; dependency: vendored-crates (h2 0.3.26, jsonrpsee-types 0.26.1). Issue: #11389.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Source: [harness/](harness), [harness-jsonrpsee/](harness-jsonrpsee), independently authored (MIT). Base commit: `c5d934caf6`.
- Claim status: observation for bytes, unwind programs, exception tables, constants, panic locations and destinations; inference for type names.
- Scope: static comparison. The node and the harnesses are not run. No gate is requested.

## Result

| Node function | Bytes | Equal without masking | Fields | Compiled function | Build |
| --- | ---: | ---: | ---: | --- | --- |
| `0x151d0f0` | 21,549 | 19,769 | 455 | `h2::proto::Connection<MaybeHttpsStream<TcpStream>, client::Peer, SendBuf<Bytes>>::poll` | `client` |
| `0x2a7c890` | 16,529 | 15,239 | 326 | `h2::server::Connection<Rewind<AddrStream>, SendBuf<Bytes>>::poll_closed`, `proto::Connection::poll` inlined | `server` |
| `0x2f1e760` | 584 | 539 | 12 | `jsonrpsee_types::ErrorObject::owned` | `jsonrpsee` |

None of the three was in a registered window. All are equal outside relocation fields, with equal unwind programs and exception tables, and every field
resolves in the node with one address per symbol. This is upstream code: no first-party credit.

## How the two h2 functions were found

The method is that of `RE-002-i11388-hyper-unit-grouping` (PR #20662). rustc emits a codegen unit's functions in symbol order, so the neighbours of a
function in #115 show which modules shared its unit, and that sharing decides what is inlined. Padding functions (`__hlpad`) give a module a unit of its own.

- `client`: codec, connection, framed_read, settings, prioritize, recv and counts of h2 share the unit. `alloc::raw_vec` must **not** be in it. With it, the
  function has 21,544 bytes: a `RawVec` drop in the same unit is compiled to `test/jle`, one from another unit to `neg/jo/jae`, as in #115.
- `server`: [server_padded.txt](harness/server_padded.txt) lists the modules outside the unit. `alloc::vec` must stay in it (15,902 bytes otherwise).
- Padding, pad sizes and unit counts are properties of these harnesses, not claims about the node's build files.

`0x2f1e760` was reported by lane #11391 (`RE-002-i11391-harness-unset-sweep`, PR #20718) as a masked match. The harness is `harness-b` of
`RE-002-node115-part-vendored-crates-14-jsonrpsee-batch` without its `codegen-units = 16` for dependencies; with that line the function has 576 bytes.
This packet adds what was missing there: relocations, callees, unwind program and exception table. The instance's type arguments are not derived.

## Limits

- `records.json` (`referents`) says for each callee whether its compiled body equals the node's. Many callees of the two h2 functions do not (for example
  `FramedWrite::flush`: 2,536 and 4,223 bytes built, 3,787 and 2,467 in the node). They lie in other units, and these builds do not reproduce those. Their
  identity rests on the consistent binding and on the registry's own label at each address. No callee is claimed here.
- `Headers` and `PushPromise` have identical drop glue (`0x152bda0`, `0x2ab3d60`); the registry names it after the second.
- `0x2a66330` (17,196 bytes) stays open. Symbol order and callees make it `hyper::server::conn::upgrades::UpgradeableConnection::poll` with `ProtoServer::poll`
  inlined (inference). In the `server` build its callees `0x2b01010`, `0x2aadfc0`, `0x2aab980`, `0x2aac410`, `0x2b3ef40`, `0x2b3f6e0`, `0x2a6b880` and
  `0x2b71350` are equal, but `Dispatcher::poll_inner` (`0x2b018e0`, 15,139 bytes in #115) is inlined into it (33,013 bytes). Without padding futures-channel
  it stays out of line (13,994 bytes), but then the drop of `hyper::body::Sender` differs and the caller has 18,215 bytes.

## Reproduce

VENDOR is a cargo directory source with the packages of [packages.tsv](packages.tsv); none of their source is in this packet. rustc 1.95.0 and
rustfmt of nightly-2025-03-01. The scripts also read files of `RE-002-i3929-p01-hyper-fork-client`, `RE-002-i3922-hyper-fork-cg17-extras` and
`RE-002-node115-hyper-h2-instances`.

    HLM_VENDOR=VENDOR python3 -B research/work-items/RE-002-i11389-h2-unit-rows/verify.py --rebuild --controls

`harness-jsonrpsee` needs a `.cargo/config.toml` that names the same directory source. Without `--rebuild` the stored bodies are checked against the node.
Output: [offline.log](offline.log). License of the compared packages: MIT, or MIT OR Apache-2.0.

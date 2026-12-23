# RE-011 · 3922 · RpcModule::new and Arc::drop_slow for the write-forwarder context (`0x16b4720`, `0x16bc1a0`)

- Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Component: `evm-rpc` (issue 3922). One newly registered window: `0x16b4720..0x16b4826` (262 B, exclusive end). The second compared function, `0x16bc1a0..0x16bc204` (100 B), is already registered (`node115-i3929-hse2-16bc1a0`, a layout-equivalent Arc::drop_slow with unknown payload) and is not registered again; this packet only names its payload.
- Method: static disassembly and a Rust rebuild. The captured binary is never executed.

## Result

| Window | Bytes | Raw-equal | Non-relocation diffs | LSDA call sites |
| --- | ---: | ---: | ---: | --- |
| `0x16b4720` RpcModule::new | 262 | 212 | 0 | equal (6 rows) |
| `0x16bc1a0` Arc::drop_slow | 100 | 84 | 0 | equal (2 rows) |

Together: 362 B, 296 B raw-equal, 17 relocation fields, 9 harness symbols to 9 node 115 destinations one-to-one (see `offline.log`).

## Observations (from node 115)

- `0x16b4720` has one caller, `0x17512c0` (registered evm-rpc write-forwarder module builder). The caller passes a 0xd0-byte context: a 0xc8-byte `base` HTTP client (built by `0x15a02d0`) and a chain byte at `+0xc8`.
- `0x16b4720` allocates an Arc of the context (memcpy 0xd0 + malloc) and a second Arc of a 32-byte constant. Its landing pad calls `0x16bab30` (drop of the context, field drops at `+0x68/+0x88/+0x90/+0xa8` match the hyper client drop) and calls `0x16bc1a0` through the GOT.
- `0x16bc1a0` calls `0x16bab30` and frees the 0xe0-byte ArcInner with `sdallocx`.

## Rebuild

`verify.py --rebuild` copies `harness/` to a work directory, unpacks hyper 0.14.16 from the cargo cache, applies the fork patch of [RE-002-i3929-p01-hyper-fork-client](../RE-002-i3929-p01-hyper-fork-client) and builds with rustc 1.95.0, Thin LTO, opt-level 3, 16 codegen units (9 for the `evmrpc` stand-in crate), jsonrpsee 0.26.1, hyper-tls 0.5.0, tikv-jemallocator 0.6.0. The `base` crate is the RE-009 HttpClient source. The matching compiler functions are
`jsonrpsee_core::server::rpc_module::RpcModule<evmrpc::forwarder::Forwarder>::new` and `alloc::sync::Arc<Forwarder>::drop_slow`.

Build devices (not claims about the node): `filler` enlarges the stand-in module, `second` is a second caller of `RpcModule::new` and `main` also instantiates `RpcModule::<String>::new`. They make rustc place `RpcModule::new` in the unit of `drop_slow` and apart from `forwarder_module`, which node 115 shows (GOT call to drop_slow, sret `mov rax,rbx` kept).

Negative results (in the run that found the design): evmrpc codegen-units 1 to 3 give 259 B (`RpcModule::new` becomes internal and drops `mov rax,rbx`); 4, 6, 8, 12 and 16 give 263 B. `simulate.py` replays the RE-012 merge rule over `cgusim-evmrpc.json` and marks the unit counts where the placement is as in node 115 (9 and 10).

## Interpretation and limits

- Inference: these are the jsonrpsee generic `RpcModule::new` and the Arc drop for the evm-rpc write-forwarder context. `0x16b4720` is attributed to `evm-rpc` (only caller and type are there) and tagged as dependency code `vendored-crates` (jsonrpsee generic).
- Names come from the harness, not from node 115 symbols (the binary is stripped). The context layout is read from the caller and the drop glue; field names are not known.
- The `--scan` output also lists other functions of the build with a single equal-length unregistered FDE (`0x2d11010`, `0x178dcf0`). They are not checked or claimed here.

## Reproduce

```sh
p=research/work-items/RE-011-i3922-forwarder-module-new
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --self-test
python3 -B "$p/verify.py" --rebuild
```

`--rebuild` needs the crates in the cargo cache (it runs `cargo fetch --locked` first) and takes a few minutes.

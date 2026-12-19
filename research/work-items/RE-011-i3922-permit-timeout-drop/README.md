# RE-011 · 3922 · Drop glue of the timed permit-acquire future (`0x29ead60`)

- Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Component: `evm-rpc` (issue 3922). One newly registered window: `0x29ead60..0x29eadc1` (97 B, exclusive end).
- Method: static disassembly and a Rust rebuild. The captured binary is never executed.

## Result

| Window | Bytes | Raw-equal | Relocation fields | Non-relocation diffs | LSDA call sites |
| --- | ---: | ---: | ---: | ---: | --- |
| `0x29ead60` | 97 | 85 | 4 | 0 | equal (3 rows) |

The 4 relocation fields map 3 harness symbols to 3 target destinations one-to-one (see `offline.log`).

## Observations (from node 115)

- `0x29ead60` has one caller: `0x2a04603`, inside the registered `expensive_call_limiter.rs:56` permit acquisition poll `0x2a04070` ([RE-011-i3922-permit-wait](../RE-011-i3922-permit-wait/README.md)).
- It reads an outer state byte at `+0x1d8`. State 0 tail-calls `0x29f5390` (registered as the drop of the tokio `Semaphore::acquire_owned` future) on `+0x10`. State 3 reads an inner byte at `+0x1d2`. Inner state 0 tail-calls `0x29f5390` on `+0xa0`. Inner state 3 calls `0x29e4430` on `+0x108` and then clears the drop flag at `+0x1d1`.

## Rebuild

`verify.py --rebuild` compiles the unchanged harness of [RE-011-i3922-permit-wait](../RE-011-i3922-permit-wait/harness) with that packet own command (`cargo +1.95.0 rustc --release --offline --locked --bin permit -- -Csave-temps --remap-path-prefix=...`, Thin<O, 16 codegen units, tokio 1.53.1, tikv-jemallocator 0.6.0). The matching compiler function is
`core::ptr::drop_in_place<permit::lu::timeout<Result<OwnedSemaphorePermit, AcquireError>, Semaphore::acquire_owned::{closure}>::{closure}>`.
Its relocations resolve to `drop_in_place<Semaphore::acquire_owned::{closure}>` (twice, `0x29f5390`),
`drop_in_place<tokio::time::Timeout<Semaphore::acquire_owned::{closure}>>` (`0x29e4430`) and `_Unwind_Resume`.

## Interpretation and limits

- Inference: the future is the `base` crate `lu.rs` timeout wrapper around `Semaphore::acquire_owned`, awaited by the evm-rpc expensive-call limiter. The window is drop glue of that instantiation. It is attributed to `evm-rpc` because its only caller is the evm-rpc permit poll and the type is instantiated there. The registry attributes the consensus timeout future drop the same way.
- The type names come from the harness, not from node 115 symbols (the binary is stripped). The equal bytes, relocation destinations and LSDA rows support the layout. They do not prove the source names.
- A scan of every function in the same build against same-length node 115 FDEs found no other unregistered unique match. The others were short anyhow/fmt bodies with 8 to 63 equal FDEs each, or the 124 B `Timeout` drop (12 equal FDEs, already registered at `0x29e4430`).

## Reproduce

```sh
p=research/work-items/RE-011-i3922-permit-timeout-drop
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --self-test
python3 -B "$p/verify.py" --rebuild
```

`--rebuild` takes about one minute with the crates cached.

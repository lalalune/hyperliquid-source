# RE-011 · #3922 · `evm-rpc` Identity Batch 10 — `evm_write_forwarder.rs:15` (`eth_sendRawTransaction` Request Poll)

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Summary

Adds **1 previously unregistered first-party `evm-rpc` `.eh_frame` FDE (`+2,381 B`)**
with **0 non-relocation byte diffs**, **2,200 / 2,381 B raw-equal**, **50/50** 1-to-1
relocation bijection, exact **8/8** jump-table entries (`0x47c1a0`, `0x47c1b0`), and
exact **24/24** DWARF `.gcc_except_table` call-site ranges & landing pads:

| Window | Size | Raw-equal | Non-reloc equal | Relocs | Anchor |
| --- | ---: | ---: | ---: | ---: | --- |
| `0x16b3dd0..0x16b471d` | 2,381 B | 2,200 B | 2,181 / 2,181 B (0 diffs) | 50 | `evm_rpc/src/evm_write_forwarder.rs:15:1` (`Loc 0x6409480`), `jsonrpsee-core/src/server/rpc_module.rs:634:18` (`Loc 0x6409170`), `"bytes"` (`0x47c3c3`), `"Bytes"` (`0x47c3c8`) |

## Build & Verification

Zero `crates.io` registry dependencies: offline `rustc +1.95.0` ThinLTO rebuild
(`-O -C overflow-checks=yes -C codegen-units=16 -C lto=thin`) reusing vendored
`bytes 1.11.1`, `tikv-jemallocator 0.6.0` (from Batch 4 `work/regdeps`), Batch 7
`rpc.rs`, and `src/evm-rpc/src/request_poll.rs`.

```sh
p=research/work-items/RE-011-node115-evm-rpc-identity-batch-10
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --rebuild --self-test
```

Neither `artifacts/node/115/hl-node` nor any compiled comparison binary is executed.
No gate change.

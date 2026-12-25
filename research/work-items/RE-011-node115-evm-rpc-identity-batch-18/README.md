# RE-011-node115-evm-rpc-identity-batch-18

Component `evm-rpc` (#3922), Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. MIT. What source structure gives the function that
turns a block's stored system transactions into RPC transactions?

## Result

| Function | FDE | Bytes | Raw equal | Relocations | LSDA rows | Unwind | Other differences |
| --- | --- | ---: | ---: | ---: | ---: | --- | ---: |
| System transaction projection | `0x232dff0..0x232e7c5` | 2,005 | 1,896 | 28 | 17 | equal | 0 |

Relocation-qualified, not raw-equal: only relocation fields are masked and symbols map one-to-one to target
destinations. Both jump tables, the `Location`, three constants and eleven callees are rechecked in the ELF.

## Reproduce

```bash
p=research/work-items/RE-011-node115-evm-rpc-identity-batch-18
python3 -B "$p/verify.py" --rebuild --self-test --control
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Static only: neither the node nor the probe is executed. Dependencies are built offline from the existing lockfile of
[the server macro packet](../RE-011-i3922-evm-rpc-server-macro/README.md) into `work/`. `verify.py` reuses helpers of
[batch 14](../RE-011-node115-evm-rpc-identity-batch-14/README.md).

## Findings

The transaction, receipt log, envelope, header and RPC types are the real alloy 2.1.1 types, not sized stand-ins.

- The sender of a row is its stored address. Without one, a contract creation gives the zero address, a call with
  **empty calldata** gives `0x2222…22`, and any other call looks its recipient up (`0x29ba3d0`, `evm_store.rs:627`).
  The [address packet](../RE-001-node115-system-rpc-address-projection/README.md) left the tested field unnamed. It is
  the length of `input`. This agrees with `src/evm-rpc/src/system_tx.rs`, which needed no change.
- The row's receipt is not used. It stays in the row and is dropped after the push.
- Every transaction gets an all-zero signature before its hash is taken.
- Base fee and block timestamp are passed as absent.

`--control` shows what the bytes decide: testing the nonce instead, moving the receipt out of the row, or converting the
envelope at the call site each change the function.

## Assumptions and limits

- `Rows`, `rpc`, `convert` and the field names are inferred. `convert` stands for `0x176d6c0`, whose body is not compared.
- The lookup is a boundary function that may panic. Callee bodies are not compared here.
- Writing the function as a trait method on the row vector, the two crates, the three small helper methods and the
  codegen-unit counts decide what is inlined and the record order. They are layout choices, **not** evidence of the
  original build settings or item layout.
- No gate change.

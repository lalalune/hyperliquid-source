# RE-011 · #3922 · Gas-limit retry 0x2a05ac0

Component `evm-rpc` (#3922), Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. MIT. What source structure gives the function
that runs a failed simulation again with another gas limit?
[RE-011-i3922-simulation-retry](../RE-011-i3922-simulation-retry/README.md) read its behaviour and left the body open.

Claim status: partial identity evidence. One function becomes a relocation-qualified window. No gate change.

## Result

| Function | FDE | Bytes | Raw equal | Relocations | LSDA rows | Unwind | Other differences |
| --- | --- | ---: | ---: | ---: | ---: | --- | ---: |
| gas-limit retry | `0x2a05ac0..0x2a05f56` | 1,174 | 1,086 | 22 | 12 | equal | 0 |

Only relocation fields are masked. The 11 symbols map one-to-one to target destinations. Six callees, both call sites
in `0x2a07040` and the out-of-gas table at `0x603028` are rechecked in the ELF; the compiled table has the same six values.

## Reproduce

```bash
p=research/work-items/RE-011-i3922-gas-limit-retry-match
python3 -B "$p/verify.py" --rebuild --self-test --control
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Static only: neither the node nor the probe is executed. The only dependency is tikv-jemallocator 0.6.0, built offline from
the [permit-wait](../RE-011-i3922-permit-wait/README.md) lockfile. `verify.py` reuses helpers of
[batch 14](../RE-011-node115-evm-rpc-identity-batch-14/README.md).

## Observations

- The function saves the transaction's gas limit (+0xd8), writes its third argument there and runs the simulation
  `0x2962aa0` once. An error of that run is returned unchanged.
- **Success** gives refusal tag 17 with the saved limit, so the lower limit was the cause.
- **Revert** gives tag 22 with the returned data. Empty data is released and stored as absent.
- **Halt** gives tag 2 for a nonce overflow and tag 23 with the reason for everything that is not out of gas. The six
  out-of-gas causes give tags 17, 19, 18, 20, 21, 17.
- The touched state and the logs are dropped. The gas used by the second run is not read.

## Inferences

`--control` shows what the bytes decide. These choices gave the match; they do not prove the original text.

- The result is matched in place. Moving it out of the pair first gives 1,238 B.
- The conversion of a halt reason is an ordinary function in another crate, inlined by ThinLTO. Forcing it inline earlier
  gives 1,222 B.
- The crate with the types is split into two codegen units (four also match). With one unit, or the compiler's default
  for this small crate, two copies of one move are merged and 74 bytes differ. This is a layout fact about the model, **not**
  evidence of the original build settings.
- The type layouts start from the model of [batch 20](../RE-011-node115-evm-rpc-identity-batch-20/README.md).

## Unknowns and limits

- Whether tag 19 (memory limit) and tag 2 (nonce overflow) carry a value cannot be read here: the shared store writes the
  saved limit for all of them, and a model without a value for tag 19 matches too (exploratory, not replayed). The remark
  in batch 20 that the memory limit carries no gas is therefore not decided by this function.
- The arms look like a published reth helper for the same purpose. No reth source was available to compare, so
  whether this is first-party or dependency code stays open. The window follows the component of the
  [function inventory](../RE-011-i3922-evm-rpc-function-inventory/README.md).
- Names are inferred. Environment, transaction, account and the simulation are sized boundaries. Callee bodies are not
  compared here. Linked placement is not compared.

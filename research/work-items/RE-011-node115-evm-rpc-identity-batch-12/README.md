# RE-011-node115-evm-rpc-identity-batch-12

Component `evm-rpc` (#3922), Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. MIT, no registry dependencies beyond
the already vendored batch 4 inputs. Can a clean-room model reproduce the `eth_getLogs` request poll?

## Result

| Function | FDE | Bytes | Raw equal | Relocations | LSDA rows | Unwind | Other differences |
| --- | --- | ---: | ---: | ---: | ---: | --- | ---: |
| `eth_getLogs` request poll, `evm_rpc/src/evm_rpc.rs:94` | `0x2d06f90..0x2d07e0a` | 3,706 | 3,385 | 85 | 33 | equal | 0 |

Relocation-qualified, not raw-equal: only the 85 four-byte relocation fields are masked, and symbols map
one-to-one to target destinations. Jump tables `0x60fae8`/`0x60faf8`, the literals `filter`, `Filter` and
`Invalid params`, and four panic `Location`s are rechecked in the ELF.

## Reproduce

```bash
p=research/work-items/RE-011-node115-evm-rpc-identity-batch-12
python3 -B "$p/verify.py" --rebuild --self-test --control
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Static only: neither the node nor the probe is executed.

## Implementation

[harness.rs](harness.rs) instantiates `src/evm-rpc/src/request_poll.rs` with one `Filter` argument;
[rpc.rs](rpc.rs) is the batch 11 boundary model. What this function needed beyond batch 11:

- **Edition 2024.** `Filter` has drop glue. With edition 2021 tail-expression temporaries the promoted drop
  flag at outer future +0x81 is absent. Batch 11 did not see this because its argument is `Copy`.
- **`Filter` layout.** 0x190 bytes: a two-variant block option whose byte-0 tag carries the niche
  (2 = error, 3 = none), then five 72-byte sets (40-byte hash set, 32-byte lazily built bloom list).
- **Handler future.** 0x798 bytes with filter at +0, self +0x190, extensions +0x198, state +0x790.
- **Block frequencies.** The harness crate is compiled with `-Cllvm-args=-likely-branch-weight=1250`.

## Assumptions and limits

- The branch weight is an empirical layout choice found by sweeping values, as in
  [paired request polls](../RE-011-i3922-paired-request-polls/README.md) (1500). It is **not** evidence of an
  original build flag. It selects one register split in a cold cleanup path. With the default weight the
  model is 3,711 B; 1200 gives 3,706 B with 413 differing bytes and 1300 gives 3,711 B (`--control`).
- The handler body (`0x2a2cb70`), parsers, encoder and drops are boundaries. Their destinations are checked,
  their bodies are not compared. Field types inside `Filter` are layout witnesses.
- No gate change.

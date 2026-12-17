# RE-010 · SendAsset and AgentSendAsset admission

Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Observations

The signed offsets at 0x609f00 + 4 × index select the following central
entries. Both advance R15 by eight before passing the payload.

| Index | Tag | Entry | Call | Complete wrapper FDE, end exclusive | Final call |
|---|---|---|---|---|---|
| 69 | 0xcb | 0x2bdaa4e | 0x2bdaa5e | 0x2c1a930..0x2c1aedb | 0x246ce50 |
| 81 | 0xd7 | 0x2bdab86 | 0x2bdab96 | 0x2c0fdb0..0x2c103ab | 0x2c33240 |

After the override and alias lookups, both probe prior keys for the
original and effective users. At 0x2c1abc1 and 0x2c10041, the wrappers
start reading byte lengths at payload +0x28, +0x40 and +0x58, in that
order. Each permits 100. On the first longer string they return outer
tag 15 and error 0x158 with the address of its header at +0x18, +0x30
or +0x48. The three accepted slices go to 0x2c36940. Successful selection
leads to 0x2c202b0 and 0x2c206b0 with the effective key and a zero flag
on the second call.

Arm 69 passes a copy of the original caller and forwards the final
callee's reply. Arm 81 passes the original reference and maps its
callee's 0x1a2 success to tag 14, copying errors under tag 15.
The Rust type and function names in [handlers.patch](handlers.patch)
are inferences. The prefix models only the accessed layout. Opaque
callees establish the calling boundary. The [transfer implementation
packet](../RE-010-node115-transfer-handlers/README.md) addresses the
separate state transitions.

## Comparison

The patch extends the [validator harness](../RE-010-node115-validator-dispatch/README.md).
Both builds of each symbol agree in full, including its relocation records.
The prior-key branch uses a cold hint. Returning the selector directly
in the [control build](negative.hex) compares the final length with
101 and branches below. The Result adapter produces the observed
comparison with 100 and branch below or equal. The two equivalent
conditions differ at +0x2bb and +0x2bd in each control. The experiment
does not identify the original source idiom.

| Arm | Raw bytes equal | Bytes equal outside relocations | Fields |
|---|---:|---:|---:|
| 69 | 1,396 / 1,451 | 1,391 / 1,391 | 15 |
| 81 | 1,475 / 1,531 | 1,471 / 1,471 | 15 |

Only the four-byte operands of one PC32, ten PLT32 and four GOTPCREL
records per body are excluded. The verifier checks the symbol,
instruction, addend and target of each field, plus four dynamic bindings.
It checks the complete instruction boundaries and mutates every byte
position. A changed operand must fail destination validation and every
other change must fail byte comparison. These are two relocation-qualified
wrappers, zero raw matches. Callee code, data contents, unwind bytes and
whole-ELF layout remain separate questions.

## Evidence

Change types: non-ui

Test results: Based on `043140db1f03cf49f10d462436a5f385ad28abb3`. Nine transfer tests passed in each profile, plus seven closure and call-site tests. [Validation log](validation.log) retains the commands and test results.

Proof of change: [Comparison records](records.json) include both sets of raw offsets, relocation targets, callee hashes and comparison summaries. [Rebuilt sections](rebuilt.hex) concatenate arms 69 and 81 in that order.

Runtime logs: [Offline comparison](comparison.log) covers 2,982 single-byte controls. No captured executable ran.

## Replay

Use Python 3.14, Capstone 5.0.7 and rustc 1.95.0.

```sh
e=research/work-items/RE-010-node115-send-asset-wrappers
h=research/work-items/RE-010-node115-action-dispatch-logic-byte-matches/harness
d=$PWD/work/re010-dispatch
for i in 1 2; do
  CARGO_TARGET_DIR="$d/probe-$i" CARGO_BUILD_JOBS=2 cargo +1.95.0 rustc \
    --offline --locked --release --manifest-path "$h/Cargo.toml" -p ad_val_ref -- -Csave-temps
done
python3 -B "$e/verify.py" --probe "$d/probe-1" "$d/probe-2"
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test transfers
cargo test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml --test transfers
python3 -B -m unittest -v tests.test_action_dispatch_closure_115 tests.test_action_dispatch_callsite_graph_115
make catalogue
python3 -B -m unittest tests.test_node115_catalogue.CatalogueTests.test_dependency_bytes_do_not_count_as_first_party tests.test_first_party_byte_census_115 -v
(cd "$e" && sha256sum -c MANIFEST.sha256)
```

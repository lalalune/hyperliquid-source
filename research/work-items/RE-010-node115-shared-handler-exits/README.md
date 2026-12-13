# RE-010 · Three central admission exits

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Repository base `043140db1f03cf49f10d462436a5f385ad28abb3`.

The earlier optimized builds identified three control-flow differences.
This experiment compiles each of the same Rust roots twice. The first
build must reproduce the prior section, symbol and relocations. The
second varies LLVM branch optimization. Its symbol and relocation records
must still match the first build exactly. The verification covers each
whole FDE, including cleanup and alignment.

| Wrapper | Start | Bytes | Prior differences | New raw equal | Outside fields | Fields |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| [BatchModify](../RE-010-node115-batch-handlers/) | 0x2c12050 | 1,595 | 77 | 1,536 | 1,531/1,531 | 16 |
| [OutcomeDeploy](../RE-010-node115-asset-and-vault-handlers/) | 0x2c15b40 | 1,233 | 5 | 1,169 | 1,165/1,165 | 17 |
| [EvmUserModify](../RE-010-node115-evm-handlers/) | 0x2c1d590 | 1,211 | 6 | 1,156 | 1,151/1,151 | 15 |

BatchModify now branches on equality at +0x227 to the 0x120 prior-key
rejection at +0x4be. The other branch jumps to +0x237. OutcomeDeploy
jumps at +0x438 to the tag-15 store at +0x263 and shares the return at
+0x473. Setting both LLVM options `--tail-dup-size=1` and
`--tail-merge-size=1` produced these layouts. EvmUserModify uses
`--disable-branch-fold`. Its short branch at +0x1a7 jumps to +0x1b5
on nonzero and the jump at +0x1a9 goes to +0x270 on zero. Each option
is passed with `-Cllvm-args=`. The settings were selected by comparison.
The target's actual compiler settings remain unknown.

All 88 changed bytes were differences in the prior comparisons. No other
bytes changed. The only normalization covers 48 four-byte signed ELF
PC32, PLT32 or GOTPCREL fields with addend −4. The original checks bind
each source field to a linked call or data operand. The unchanged Rust
declarations and opaque callees retain the scope limits in the three
original packets. This establishes individual wrapper comparisons across
4,039 bytes. It leaves the called functions, data objects, full-crate
link and whole-node identity open. Each root uses its own compiler
settings. No target byte was used as compiler input.

## Reproduce

Run from the repository root with Python 3.14, Capstone 5 and the locked
offline dependency cache. The original build functions pin rustc 1.95.0,
edition 2021, optimization level 3, overflow checks, 16 codegen units and
ThinLTO. `records.json` lists per-wrapper flags and previous hashes.
`rebuilt.hex` concatenates the unlinked sections in record order.

```sh
p=research/work-items/RE-010-node115-shared-handler-exits
h=research/work-items/RE-010-node115-action-dispatch-logic-byte-matches/harness
export CARGO_TARGET_DIR="$PWD/work/re010-exits/target"
cargo +1.95.0 build --manifest-path "$h/Cargo.toml" --offline --locked --release -p ad_val_ref
python3 -B "$p/verify.py" --rebuild --deps "$CARGO_TARGET_DIR/release/deps"
python3 -B -m unittest -v tests.test_action_dispatch_shared_exits_115 \
  tests.test_action_dispatch_batch_handlers_115 tests.test_action_dispatch_asset_and_vault_115 \
  tests.test_action_dispatch_evm_handlers_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: The three baseline and alternative builds reproduced.
All 16 focused checks passed. The controls modify each call and data
destination, both branches in each wrapper, field descriptions and
non-relocation bytes.

Proof of change: `records.json` records linked operands and branch
destinations for each complete router entry. Original negative records
and source files are unchanged. The registry adds just these three bodies.

Runtime logs: `validation.txt` contains the offline rebuild and test log.
The captured node was read as data only.

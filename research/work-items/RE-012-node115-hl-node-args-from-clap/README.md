# RE-012 — hl-node `Args::from_clap` 0x564cce0: partial (146/155 instructions aligned)

Component `node-runtime`, issue #3927. Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Window `0x564cce0..0x564cf36` (598 bytes, one `.eh_frame` FDE). The captured
ELF is read as data only. Nothing was executed except our own rebuilt Rust.

**Status: partial. Not a byte match.** No window is registered and no gate changes.

## Result

[model/](model) is a clean-room Rust model built by [build.sh](build.sh)
(rustc 1.95.0, ThinLTO, overflow checks, jemalloc). [verify.py](verify.py)
normalizes both bodies with capstone (call and jump targets and RIP
displacements are masked) and writes [records.json](records.json):

| | target | model |
| --- | ---: | ---: |
| bytes | 598 | 602 |
| instructions | 155 | 155 |
| aligned equal instructions | 146 | 146 |
| residual hunks | 3 | |

The residual is one block-placement difference. After `value_of("key")`
returns `Some`, the target tests the length with `jns` and lays out the
capacity-overflow call `handle_error(0, len)` inline, directly followed by
the `None` block (`movabs r15, 0x8000000000000000` and the subcommand load).
The model branches with `js` and places those 8 instructions later in the
function. The other 146 instructions align in order.

Four fail-closed controls (three single-byte target mutations and one model
mutation) all change the comparison result (`controls_rejected: 4`).

## Observations (target)

- `0x564cd06` and `0x564cdae` call `0x4e4ca30` directly with the literals
  `chain` (`0x92a7be`, 5 bytes) and `key` (`0x92ab2c`, 3 bytes).
- `chain` is parsed inline by comparing 4- and 7-byte words
  (`Local`/`Sandbox`/`Testnet`/`Mainnet`, result byte 0..3 in `bpl`). A
  failure calls the `Result::unwrap` failure path through a GOT slot with the
  43-byte unwrap-on-Err message at `0x92a732`, a zero-sized error `Debug`
  vtable at `0x64aae00` and Location `0x64ab288`.
- `key` becomes an `Option<String>`: length check, `malloc` through a GOT
  slot, `memcpy`. A null allocation jumps to a second `handle_error(1, len)`
  call at `0x564cf07`.
- The subcommand `Box` is read from `[matches+0x48]`: name at `+0x8/+0x10`,
  sub-matches at `+0x18`. They are passed to `from_subcommand` through a GOT
  slot. Tag 16 (`None`) goes to an `Option::unwrap` failure.
- Locations `0x64ab288`, `0x64ab258` and `0x64ab270` have a 19-byte file name
  and lines 21:5, 22:12 and 26:14. 19 bytes is the length of
  `node/src/hl_node.rs`. The pointers are run-time relocations, so this
  packet does not read the name itself.

## Inferences

- The function is a structopt 0.3 `StructOpt::from_clap` derive over
  `struct Args { chain: Chain, key: Option<String>, command: Command }`,
  where `Chain` is a four-variant `FromStr` enum with a zero-sized error, and
  `Command` is a 16-variant subcommand enum in another crate (GOT call).
  The model reproduces the 0x78-byte `Command` with a u64 tag.
- In the model's LLVM IR, the overflow call and the malloc-failure call
  are merged into one block with a `phi` of 0/1, which codegen splits again
  and sinks (offline.log, last command). The target keeps the overflow call in
  line. What causes this in the original build is unknown.

## Unknowns and experiments

Six spellings of the `key` conversion (`FromStr::from_str(s).unwrap()`,
`to_owned`, `to_string`, `String::from`, `into`,
`<String as FromStr>::from_str`) give identical code
([experiments.sh](experiments.sh), offline.log). Earlier probe trials, which
are not reproduced here and are not evidence, also left the residual unchanged.
They used a `PathBuf` field and a `value_of` stub that can unwind. Still
untested: the real clap 2.x `value_of` body, and `value_of_os` with
`to_str`. The clap stub in [model/clap](model/clap) only fixes the ABI
(`Option<&str>` in rax/rdx) and stops constant folding with `black_box`.

## Reproduce

```bash
p=research/work-items/RE-012-node115-hl-node-args-from-clap
bash $p/build.sh work/args-model
python3 -B $p/verify.py --model work/args-model/hl --check
python3 -B $p/verify.py --check
bash $p/experiments.sh work/args-exp
python3 -m pytest -q tests/test_node_runtime_args_from_clap_115.py
(cd $p && sha256sum -c MANIFEST.sha256)
```

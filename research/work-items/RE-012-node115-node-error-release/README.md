# RE-012: Why did the rebuilt node error release differ from node #115?

- Component: `node-runtime`, issue #3927
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation, with the inferences listed under Limits
- Addresses are ELF VAs. Static analysis and compilation only; the captured
  binary is never executed.

## Answer

The [cleanup lowering packet](../RE-012-node115-gossip-cleanup-lowering/README.md)
found no match for `0x2cbfc40` in 14 configurations. It names a different unit
split as untested; that is what matches here.

The earlier [ownership packet](../RE-012-node115-gossip-error-ownership/README.md)
recovered the error layouts but could not match the code that frees them. Its
probe was compiled as one codegen unit, because rustc silently uses one unit
when `--emit=obj` is given without `-C codegen-units`. With the release default
of 16 requested explicitly, the same layouts give the native code:

| Function | Native FDE | One unit | 16 units |
| --- | ---: | ---: | ---: |
| Non-validator startup panic, `startup.rs:355:17` | 197 | 73 | **197** |
| `drop_in_place::<NodeError>` | 213 | 133 | **213** |
| `drop_in_place::<ConsensusError>` | 101 | 92 | **101** |
| `drop_in_place::<Poll<Result<Rows, NodeError>>>` | 174 | 164 | **174** |

`Rows` is `Vec<(Box<[u8]>, Box<[u8]>)>`, the EVM key-value page rows.

Both columns come from the same [probe.rs](probe.rs). The 73-byte form is the
size of the other native panic, `0x2af6530`, which calls the glue. The earlier
packet's 187 bytes came from a different root file.

The earlier root file alone, with no other change, goes from 187 to the native
197 bytes when 16 units are requested. rustc's item listing then shows
`<Vec<u8> as Drop>::drop` and `<RawVec<u8> as Drop>::drop` in units of their
own. The likely mechanism is that LLVM merges the calls to them before ThinLTO
inlines them. The native code has that shape: one capacity load at `[rbx+rax]`,
with `rax` set to 8 or 32. Other probes that used `--emit=obj` without a unit
count may have missed first-party bodies for the same reason.

## Result

| Function | Start | Bytes | Before |
| --- | --- | ---: | --- |
| Startup panic, inline release | `0x2cbfc40` | 197 | unmatched |
| `drop_in_place::<NodeError>` | `0x2aaf620`, `0x2df6a20`, `0x56309c0`, `0x5a4b050` | 4 x 213 | unmatched |
| `drop_in_place::<Poll<Result<Rows, NodeError>>>` | `0x2aaa360` | 174 | unmatched |
| `drop_in_place::<Rows>` | `0x22fef00`, `0x2a9d270`, `0x2c8a650`, `0x57d8ea0`, `0x5a41260` | 5 x 140 | unmatched |
| Startup panic, calls the glue | `0x2af6530` | 73 | 49 raw-equal bytes |

All 12 are equal to the target with no masked bytes. The 11 new windows add
1,923 bytes. Of these, 1,223 are first-party. The five `Rows` bodies contain no
node type and are tagged `rust-alloc`. A scan of every FDE of each size finds
no other match.

`drop_in_place::<ConsensusError>` also matches outside its relocation fields at
`0x2dfa490`, `0x56365d0` and `0x5a4da30`. That type belongs to `consensus`, so
these three are left unregistered here for its owner.

`0x2af6530` is also placed, with the same body, by the
[bound relocation packet](../RE-012-i3927-node-runtime-bound-relocations/README.md),
which landed first. Its registry row is left to that packet.

## Operands

[rebuild.py](rebuild.py) fixes all 43 destinations before it reads the windows
it links:

- `sdallocx`, `panic_fmt` and the `NodeError` `Display` body: compiler symbol to
  registered body to its only GOT slot.
- `_Unwind_Resume`: dynamic symbol to PLT stub.
- Panic template: the compiler's literal, which occurs once in `.rodata`.
- Jump tables: 20 compiler block offsets, found at one position per copy.
- Panic Location: two records hold `startup.rs:355:17`. Each panic has one
  caller, and that caller loads the record directly before one of them.
- Glue called by `0x2af6530` and `0x2aaa360`: the nearest copy. This is an
  assumption about unit layout.

## Controls

- Each of 1,824 code bytes outside the fields, changed alone, is rejected.
- Each of 89 destinations swapped within a function is rejected.
- A release table that gives `EvmKvsRead` an empty arm is found nowhere.
- Changing the nested `RpcRequest` tag leaves no match in the target.
- Two builds in different directories give the same compiler functions.

## Limits

- Tag and release offsets are confirmed. Payloads that own no memory are still
  inferred, and the `Display` in the probe covers only two variants. The linked
  operand is the registered full `Display` body.
- `Poll` and `Option` give the same layout here. `Poll` matches and a direct
  `Option` gives 173 bytes, but a struct around the `Option` also matches.
- Unit count is supported by these functions, not established for the whole node.
- Unwind tables are not compared. No gate is requested.

## Reproduce

The build needs rustc 1.95.0 and the crates in the earlier packet's lockfile.

```sh
p=research/work-items/RE-012-node115-node-error-release
bash "$p/build.sh" work/node-error-release
python3 -B "$p/rebuild.py" --objects work/node-error-release --check
python3 -B -m unittest -v tests.test_node_runtime_node_error_release_115
```

Next question: what makes `0x2aac2e0` (291 bytes) inline the box release on its
unwind path? `Result<Result<Rows, NodeError>, JoinError>` with Tokio 1.53.1 has
the same field offsets but gives 260 bytes.

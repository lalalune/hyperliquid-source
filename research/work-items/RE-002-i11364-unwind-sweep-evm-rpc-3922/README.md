# RE-002 #11364 · evm-rpc (#3922): unwind records of seven compared windows with no unwind result

- Component ID: `evm-rpc` (RE-011, issue #3922), unwind records (#11364).
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Toolchain: `rustc 1.95.0 (59807616e 2026-04-14)`, Python 3.12, offline builds only.
- Claim status: observation. Each verdict compares a compiled `.eh_frame` FDE, its CIE, personality and
  LSDA with the #115 record through `tools/unwind_compare_115.py`.
- Static only: the node is parsed, never executed; nothing built is run. No byte window, data window or
  gate changes. No new dependencies; every build is the source packet's own pinned offline build.

## Why these seven

These are the seven evm-rpc windows that are registered, span one complete #115 FDE and are
relocation-qualified (one is raw-equal), but that no committed unwind ledger held a record for. The
registry therefore counted them as compared code without an unwind result.

## Result

| Window | Source packet | Function | Verdict | FDE B | LSDA B |
| --- | --- | --- | --- | ---: | ---: |
| `0x16bff00` (158 B) | RE-012-node115-agy-transport-evmrpc-b1 | `copy_json` (MethodResponse JSON copy) | padding | 64 | 17 |
| `0x17059e0` (472 B) | RE-002-i3929-elf-json-locations | `Duration` reader over serde_json `StrRead` | equal | 44 | 0 |
| `0x173fb60` (710 B) | RE-002-node115-config-median-user-state-readers | `EvmRpcConfig` `visit_seq` | equal | 68 | 0 |
| `0x1740070` (857 B) | RE-002-node115-config-median-user-state-readers | `read_from_file::<EvmRpcConfig>` | equal | 68 | 31 |
| `0x17433f0` (5,494 B) | RE-002-node115-config-median-user-state-readers | rmp-serde `any_inner` of `EvmRpcConfig` | padding | 88 | 81 |
| `0x2a35640` (1,950 B) | RE-011-node115-i3922-lookup-placements | profiled `lock::read` closure of `lookup` | equal | 84 | 73 |
| `0x2a5ec30` (245 B) | RE-002-node115-part-vendored-crates-13-axum-boxed | `via_parts` (axum `boxed` body) | equal | 64 | 33 |

Totals (`summary.json`): 5 `equal` (328 FDE bytes, 137 LSDA bytes) and 2 `padding` (152 FDE bytes,
98 LSDA bytes).

`padding` means every field is equal except four extra `DW_CFA_nop` bytes at the end of the compiled
call-frame program. LLVM pads only the last FDE of an object to eight bytes, so this says the compiled
function was the last one in its object (`response_normal.o`, and codegen unit 0 of the `file`
program). The CIE, personality, LSDA and type entries are equal in both rows. No row is upgraded or
claimed beyond its verdict.

Binding. Each compiled function is selected by a name pattern and must equal the #115 body outside its
relocation fields (`unwind_compare_115.same_code` and `Object.relaxed`), with exactly one hit. The
`duration` build is a linked image, whose operand fields the tool cannot locate, so for `0x17059e0` the
linked body must instead equal the committed `duration.bin` outside the relocation fields recorded in
`duration.json` (three 4-byte call displacements differ, all inside those fields).

## Reproduce

```sh
p=research/work-items/RE-002-i11364-unwind-sweep-evm-rpc-3922
python3 -B "$p/verify.py"            # offline recheck against #115, no compiler, 8 negative controls
python3 -B "$p/verify.py" --build    # rerun the five source builds (about one minute) and rewrite the ledger
python3 tools/run_tests.py --only tests/test_unwind_sweep_evm_rpc_3922_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`--build` runs, into a fresh directory under `work/` that it removes afterwards: the agy `build.sh`;
the config-median `build.sh` with `RUNS=first PROGRAMS=file`; the elf-json-locations `build.sh`; the
axum packet's `census.py --build`; and the lookup packet's hash-pinned donor driver
(`RE-011-node115-i3922-step2-b`), keeping the object whose SHA-256 the lookup packet pins. Two
independent `--build` runs gave byte-identical `results.tsv` and `records.jsonl`; `offline.log` is the
raw output of the second run and of the offline recheck.

`tools/unwind_registry.py` imports `results.tsv` automatically (glob `RE-002-i11364-unwind-sweep-*`).

## Negative controls

All eight are rejected: altered row digest, flipped compiled CFA byte, compiled range off by one,
flipped compiled LSDA byte, relabelled verdict, row moved to a neighbouring start, dropped row and
duplicated row.

## Not shown

Relocated FDE fields (PC begin, LSDA pointer) are linker output and are not compared. The code windows
are registered by their source packets, not here. The evm-rpc identity gate stays open: 17 evm-rpc
FDEs remain without a window, and most registered windows are relocation-qualified rather than
raw-equal.

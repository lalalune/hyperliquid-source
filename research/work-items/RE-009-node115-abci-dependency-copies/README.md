# RE-009: dependency tags for eight abci windows that copy dependency code

- Component: `abci` (issue #3923). Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation (static disassembly of #115 and the registry). No window is added or removed and no byte count changes. Eight existing `abci` windows (1,683 B) gain the `dependency` tag their source already has, so they no longer count as first-party abci credit.

## What was found

`RE-001-node115-function-owners/owners.tsv.gz` proves these eight functions belong to `sysroot:core` or `sysroot:std` by the "copy" rule, which means they have the same code and destinations as another function. The registry tags that other function as a dependency, but the abci copy had no tag. `check.py` disassembles both members of each pair in #115 and resolves every RIP-relative operand. A difference is accepted only for:

- a call to a listed copy of the source callee: `0x41d4490`/`0x23378b0` (BufWriter drop) and `0x41c6ff0`/`0x2308f50` (`drop_in_place<io::Error>`, also compared);
- a recursive call: the source calls itself and the copy calls a listed copy of the source;
- a lea to `.data.rel.ro` bytes that are equal in both functions (one panic `Location`).

| Copy (abci) | Source window | Bytes | Source tag | Code |
| --- | --- | ---: | --- | --- |
| `0x24a7460`, `0x5615af0` | `0x1608320` (serialization) | 19 each | rust-core | `<&&str as Debug>::fmt` |
| `0x2930210`, `0x2930b30` | `0x1892ee0` (foundation) | 202 each | rust-core | `drop_in_place` for an L1Map row |
| `0x3d95590`, `0x41c70d0` | `0x23128d0` (storage) | 316 each | rust-core | hash tree optional child drop |
| `0x5b16ef0` | `0x562c460` (abci) | 261 | rust-core | `drop_in_place<Vec<Checked>>` |
| `0x41d4490` | `0x23378b0` (storage) | 348 | rust-std | `drop_in_place<BufWriter<blake3::Hasher>>` |

The windows keep `component: abci`, because their callers are abci code. The labels of `0x24a7460` and `0x5615af0` ("ABCI state diagnostic quoted text") now name the function they are.

## Not changed

- `node115-xcopy-2e8b6c0` (exact copy of `0x24a7460`) is in `exact-copies.json`, which the copier session writes. It should follow the new source tag on its next run.
- 27 other abci windows proved `sysroot:core` by the "drop-slot" rule (first slot of a vtable) or as copies of the untagged `drop_in_place<L1Map<K80, V80>>` at `0x2930f20`. These are drop glue for first-party map types, and the drop-slot rule does not show upstream code, so they stay untagged here.

## Reproduce

    python3 research/work-items/RE-009-node115-abci-dependency-copies/check.py
    python3 tools/run_tests.py --only tests/test_abci_dependency_copies_115.py

`offline.log` holds the run before the registry change (8 mismatches, exit 1) and after it (0 failures, exit 0). Needs `capstone` and `pyelftools`. No target execution.

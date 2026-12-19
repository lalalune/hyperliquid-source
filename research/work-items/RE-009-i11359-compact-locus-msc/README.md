# RE-009 #11359: compact Locus `msc` under root slot 0 (child 15)

- Component ID: `abci`, hl-node #115 root inputs under #11359 (synchronization and validation with the real formats).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`, 105,896,032 bytes, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: branch `claude/i11359`, after [RE-009-i11359-compact-locus-uar](../RE-009-i11359-compact-locus-uar/README.md).
- Claim status: observation for the bindings below, re-derived from the ELF by `verify.py`. The Rust reader is independently authored. Slot 0, slot 31 and every root-level gate remain open.
- Scope included: the compact reader for Locus child 15 `msc` (Locus `+0xa38`, 0x40 bytes up to `ctr` at `+0xa78`). It covers six scalar inputs and the `uts` Address/u64 map in ring and tree forms.
- Scope excluded: the Exchange-level `msc` (root slot 58, already in `exchange_msc.rs`), the other eight unread Locus children (`cls`, `scl`, `ftr`, `ust`, `blp`, `ctr`, `uac`, `vlt`), slot 31, any #115 root value, certificates and replay.

## What changed

`src/hl-node/src/checkpoint_root/locus_msc.rs` reads `msc` from the compact image and fills Locus child 15. `uts` reuses `ring_maps::project` and its tree walker. For a zero compact image the report now reads:

```text
... locus missing 8/16 children [0.1] cls [0.2] scl [0.3] ftr [0.4] ust [0.8] blp [0.10] ctr [0.11] uac [0.12] vlt
```

The `uaR` corruption test now compares lists of missing children, not report text, so later children do not change it.

## Evidence

All addresses are ELF VAs. `verify.py` authenticates the target and re-runs the [Locus capture table verifier](../RE-009-node115-locus-context-root-captures/README.md). It then checks 63 instruction sites in 4 FDE-bounded bodies, 6 descriptors, 1 relocation slot, the `apw` thunk and the arity test of the group runner.

| Raw path | Field | Compact input | Binary evidence |
| --- | --- | --- | --- |
| `[0,15]` | `msc` | Locus `+0xa38` | Descriptor `0x6479560` (visit `0x3d24cb0`, create `0x3d1da10`), captures row `0.15`. Visitor `0x3d24cb0` stores seven (pointer, descriptor) slices at `[rsp+8+0x10k]` and passes them in this order, through `0x3d24d34`-`0x3d24de0`, to `0x41ae3e0`. That runner requires seven destination children (`cmp qword ptr [rdi + 0x10], 7`). |
| `[0,15,0]` | `apw` | 8 bytes at `+0x20` | `0x3d24cba`, descriptor `0x64788e0` → `0x1603ec0` = `jmp *0x64df4d0` → `0x1419900`. That function loads `movsd` from `[rdi]`, tests capacity 8, stores and adds 8, so the stored binary64 bits are appended unchanged (signed zero is kept). |
| `[0,15,1]`, `[0,15,2]` | `ape`, `tse` | bytes `+0x38`, `+0x39` | `0x3d24ccf`, `0x3d24ce4`, descriptor `0x6474380` → byte writer `0x1419d40` (bound in [RE-009-i11359-compact-locus-context](../RE-009-i11359-compact-locus-context/README.md)) |
| `[0,15,3]`, `[0,15,4]` | `mts`, `nts` | qwords `+0x28`, `+0x30` | `0x3d24cf2`, `0x3d24d07`, descriptor `0x6473ff8` → `0x14199b0` |
| `[0,15,5]` | `uts` | 32-byte map at `+0` | `0x3d24d15`, descriptor `0x6478908` → `0x3c57ad0`. Ring rows are 0x20 bytes (`0x3c57c25`/`2c`/`33`, `0x3c57ce9`). The key goes to `0x6476bc0` (Address) and the qword value at `+0x18` (`0x3c57cf2`) to `0x6473ff8`, which is one shared stream. The count is `+0x18` (`0x3c57ae1`, `0x3c57d79`, `0x3c57d96`). The runner is `0x41adc70` (`0x3c57dcb`). In the tree form, iterator `0x37c4430` reads parent `+0`, values at `+8+8i`, keys at `+0x60+20i`, the parent edge at `+0x13c`, the length at `+0x13e` and edges from `+0x140`. These match the existing `trees.rs` stride-32 row. |
| `[0,15,6]` | `scr` | byte `+0x3a` | `0x3d24d26`, same byte descriptor |

This agrees with the named-side table of [RE-009-node115-rmp-locus-misc-root](../RE-009-node115-rmp-locus-misc-root/README.md).

## Implementation and tests

The Rust is new MIT code. The reader rejects a bool byte other than 0 or 1. This is fixture admission, as for `use_system_nonce`, not a claim about the native writer, which appends the stored byte. In that case only `msc` becomes unknown. An unreadable `uts` map also leaves `msc` unknown.

`src/hl-node/tests/checkpoint_locus_msc.rs` (5 tests) builds the expected trees from the named-side table, with the field offset taken from the pinned `captures.tsv`. The tests cover:

- a zero field, where the map hashes only its count;
- distinct scalars, including `apw` = -0.0, which differs from +0.0. A one-byte change in each scalar changes only its own child;
- a wrapped `uts` ring, plus three failure cases: a missing backing store, a short backing store and a duplicate key;
- the `uts` tree form, with separate value and key arrays;
- an invalid bool in each of the three bool fields, which leaves only `[0.15] msc` unknown.

## Reproduce

From the repository root, on Linux x86-64 with Python 3.12, capstone 5.0.7, Rust 1.95.0 and the pinned target:

```sh
python3 -B research/work-items/RE-009-i11359-compact-locus-msc/verify.py --cargo
```

`verify.py` rejects all 20 of its mutation controls:

- 5 relocation rebindings;
- 7 instruction edits: `ape` source offset, `apw` source offset, `uts` stride, `uts` value offset, tree key array, f64 width and `scr` source offset;
- 8 edits to the Rust offsets, child order and shared tree layout.

Output is in [offline.log](offline.log). This was static analysis only. No captured executable was run or emulated, and no network, chain data, key, signing or paid sync was involved.

## Results and limitations

- Locus children with readers: 8/16 (`ctx`, `chn`, `pdl`, `uaR`, `qus`, `hcm`, `pmu`, `msc`).
- Root slots still missing for any compact image: 2/59 (0 `locus`, 31 `hyper_evm`). `compute_state_root` still refuses, so no #115 root value is produced or claimed.
- The tests use synthetic compact images. Parity with a real #115 capture remains open.
- No byte-window registry change, and no progress gate is requested.

Next question: `vlt` (`+0xa18`, visitor `0x3c64570`). It is a ring-or-tree Address map with 0xd0-byte rows and the value at `+0x18` (tree iterator `0x37c7f00`, node length `+0x8ce`). The 184-byte value visitor is `0x44e6290`, with 13 children. Two of them are nested: a follower map at `+0x50` (`0x3c4f3b0`, stride 0x48, record visitor `0x44e79b0`) and an enum at `+0` (`0x44e9a00`) whose tag-2 payload is an Address set (`0x450ffc0`).

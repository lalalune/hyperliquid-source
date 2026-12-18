# RE-007 #3920 · DEX entry-spill scheduling negative evidence

- **Component:** `dex-registry` (GitHub issue #3920)
- **Target:** Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Base:** `76c195109a95d6b5c495f607bd0d847f703f087b`
- **Bounded question:** does the existing volatile-`u32`/reversed-condition candidate reproduce target FDE `0x4527670..0x4527821`?
- **Claim status:** durable static negative evidence. **Unmatched extent and register allocation; no registration, raw-equal, identity, gate, or progress credit.**

## Result

The closest existing candidate is **423 bytes**, ten bytes shorter than the **433-byte** target. Both complete bodies decode to **103 instructions with exactly the same mnemonic sequence**. This is not byte identity: the candidate and target have different register allocation, instruction encodings, branch displacements, and relocation positions. `raw_equal_bytes` and `normalized_equal_bytes` are deliberately null.

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| Target FDE body | 433 | `f43a04d263a5aaba601f3ab680d3cb940bd3fd9297b30c2596c47e0500178e3f` |
| Closest Rust candidate body | 423 | `1efb46ec3241fcdcf882dd9a48621c322605347d2ff1706b73a60c5aab269c54` |
| Shared 103-line mnemonic sequence | — | `d8e683f618b4d416db4cddbb628abad4b04e49f554023cfe492c88588a40bced` |

The complete raw bodies are [target.bin](target.bin) and [candidate.bin](candidate.bin). Complete Capstone and original objdump output are retained as [target.disasm](target.disasm), [candidate.disasm](candidate.disasm), [target.objdump](target.objdump), and [candidate.objdump](candidate.objdump). [instructions.json](instructions.json) pairs every target and candidate instruction with offsets, bytes, mnemonics, and operands; [mnemonics.txt](mnemonics.txt) is the exact shared sequence. [candidate.rcgu.o](candidate.rcgu.o) permits object/relocation replay without rebuilding.

## Established scheduling observations

1. Both bodies have the same entry instruction at offset `+0x11`: bytes `44 89 44 24 04`, `mov DWORD PTR [rsp+0x4],r8d`. The predecessor instead moved `r8d` to `ebp` and spilled later.
2. Both have the same reducing-first late sequence: `cmp al,2`; `je`; `cmp BYTE PTR [rsp+0x4],0x0`; `jne`; materialize rejected tag; `test al,1`; `jne`. The target sequence begins at `+0x13b`, with the byte comparison at `+0x143`; the candidate begins at `+0x132`, with the byte comparison at `+0x13a`.
3. The residual is register allocation. At `+0x5b`, both disassemblies read `[r13+0x408]`: the target loads the approvals first word (the `Option<Rows>` tag/niche) into `rbp`, while the candidate uses `r14`. This is not the house `kind` read; the packet layout places `kind` at `0x378` and `approvals` at `0x408`. The target materializes error tags in `r14w`, while the candidate uses `bp`. In the late rejected-tag instruction, target `+0x14a` is `mov r14w,0x120`; candidate `+0x141` is `mov bp,0x120`. These encoding differences and the resulting displacements account for the remaining unmatched bodies; no byte or relocation qualification is inferred from the shared mnemonic sequence.

The target helper addresses `0x44e0810`, `0x35bea90`, and `0x455ada0` remain observations only. Error-cleanup, tree-search, and ring-search helper identities and bodies remain unknown. The stand-ins in `main.rs` are codegen devices, not reconstructed helper semantics. The volatile entry write and reversed `u8` condition are likewise experimental devices, not claims about original source.

## Negative variant inventory

[variants.json](variants.json) records all **36 completed candidate outputs** and **one compile-rejected source variant**. Every completed output has a raw body, full Capstone disassembly, original objdump output, length, and SHA-256 under [variants/](variants/). Saved source projections are under [variants/src/](variants/src/); no new compilation was performed while packaging.

| Group | Result |
| --- | --- |
| `u8-reversed` | Closest 423-B body described above. |
| `generic-hold-1`, `generic-hold-2` | Zero-code pressure produced the closest body byte-for-byte; no additional credit. |
| `volatile-write` | Exact entry store, but later `cmp al,1` and DWORD reducing comparison. |
| `volatile-write-rawbool`, `union` | Exact entry store, but later `cmp al,1` and byte-bit test. |
| `volatile-write-u8` | Exact entry store, but restricted-first branch and `movzx`/`test`. |
| `rawbool-reversed` | Reducing-first order, but `test byte,1` instead of target `cmp byte,0`. |
| `volatile-write-bool` | 449 B; stack size, live ranges, and CFG changed. |
| `r8`, `r8-comment`, `r8-in-lateout` | 441 B; `bpl` residency and later CFG/register drift. |
| `r8-lateout` | 435 B; earlier `ebp` copy but late spill remains. |
| `cpu-native` | 427 B; scheduling and address formation changed. |
| `u8-reversed-r14-hold` | 423 B; index offset moved to `r12`, non-target allocation remains. |
| `u8-reversed-blackbox-kind` | 438 B; additional spill/reload instructions. |
| Required/rejected/both `r14` error constraints | 415 B, 429 B, or 420 B; return-path merging and tag materialization changed. |
| Native integer parameters, aligned/union storage, `Cell`, `UnsafeCell`, references, `MaybeUninit`, and `x86-64-v2/v3/v4` | Optimized to the predecessor 435-B baseline with late spill. |
| `u8-reversed-rbp-kind` | Compile-rejected: Rust inline assembly cannot use `rbp` as an operand. |

The predecessor PR **#11501** remains separate at commit `7d60f90011680c1950ca3147ce0e9247a470afe4`; this packet does not update or merge it. No byte-window registry, acceptance gate, component integration, or main/shared source file is changed. Generated inventory tables are refreshed only through `make catalogue`.

## Replay and corruption checks

Environment: Linux x86-64, Python 3.12, Capstone, pyelftools, authenticated node #115 artifact. Verification is replay-only: it performs **no compilation**, executes neither the captured target nor the synthetic candidate, and requires no network access.

```sh
cd research/work-items/RE-007-node115-dex-entry-spill-negative
python3 -B verify.py --verify-only --self-test
sha256sum -c MANIFEST.sha256
cd ../../..
python3 -B -m unittest tests.test_dex_registry_entry_spill_115
```

The verifier authenticates the target and exact FDE, replays the candidate object and relocations, checks both complete disassemblies and all 103 paired instructions, verifies every negative variant, and rejects all credit claims. The 32 corruption controls cover target/candidate bytes, entry and late instructions, record hashes and extents, every credit field, mnemonic/pairing drift, FDE bounds, variant bodies/records, object bytes, Capstone/objdump drift, and manifest corruption.

New Rust and documentation in this packet are MIT. Imported target bytes and existing support projection retain their existing terms.

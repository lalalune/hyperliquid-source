# RE-010 #3924: Liquidation group selectors `0x523f7f0` and `0x523ff20` (0 non-relocation diffs)

Clean-room Rust `1.95.0` ThinLTO match for the two outer liquidation asset-group
selectors in `action-dispatch` on Linux x86-64 node `#115`
(`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
All addresses are virtual addresses in the authenticated ELF. No captured binary
or compiled Linux object is linked or executed.

## Summary & Denominators

Supersedes the 4-byte-diff candidate in
[`RE-010-i3924-group-reloads`](../RE-010-i3924-group-reloads/README.md) in place
inside [`ported-codex-branches-115.json`](../../byte-windows/ported-codex-branches-115.json),
preserving both superseded records verbatim under `prior_candidate`:

| Selector | Range (end excl.) | Size | Non-reloc bytes equal (`byte_progress.compare`) | Raw-equal bytes | Relocation fields | Capstone insns | Unwind (`.eh_frame` / LSDA) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| Timed (`DEX = 0x7c0`) | `0x523f7f0..0x523ff15` | `1,829 B` | `1,765 / 1,765` (`0` diffs) | `1,769 / 1,829` | `16` (`64 B`) | `434 / 434` | `equal` (`5766d156175d829b`, FDE `84 B`, LSDA `61 B`, `9` call sites) |
| Recording (`DEX = 0x1330`) | `0x523ff20..0x5240645` | `1,829 B` | `1,765 / 1,765` (`0` diffs) | `1,769 / 1,829` | `16` (`64 B`) | `434 / 434` | `equal` (`5766d156175d829b`, FDE `84 B`, LSDA `61 B`, `9` call sites) |

- **Registry impact (explicit denominators)**:
  - `action-dispatch` first-party component windows in
    `research/catalogue/byte-coverage.json` (`components["action-dispatch"]`,
    `755` total): **`753/755 -> 755/755`** relocation-qualified (**`2 -> 0`**
    non-relocation-qualified, `+3,658 B`).
  - Global non-relocation-qualified windows across all `134,523` catalogue
    windows: **`18 -> 16`**.
  - `research/progress.json` is unchanged (`No gate change.`).
- **Unlinked object bytes**: [`bodies.bin`](bodies.bin) (`3,658 B`, SHA-256
  `70735f761604386546100ed0265ebac8e90b33a752753f2abcae8b5c3a43c96b`) stores the
  raw unlinked compiler object function bodies (`0..1829` timed, `1829..3658`
  recording) with `00000000` placeholders retained in all `16` masked relocation
  slots per function (zero target bytes copied or patched into `bodies.bin`).
  The two sibling bodies differ only at the four `Context::dexes` displacement
  bytes `[84, 85, 387, 388]` (`0x7c0` vs `0x1330`).
- **Relocation bindings (`16` per function)**: `1` predicted PLT symbol
  (`_Unwind_Resume` at `+1817` -> `0x63f0a50`) and `15` statically verified
  internal `#115` targets (`resolution: target_filled` in [`records.json`](records.json)):
  - `+102, +1404` (`R_X86_64_GOTPCREL`): GOT slot `0x64e5b38` -> `0x46aac00` (`asset_46aac00`)
  - `+164, +1468` (`R_X86_64_PLT32`): FDE `0x51d20f0..0x51d224f` (`BTreeSet<u64>::insert`)
  - `+1695, +1809` (`R_X86_64_PLT32`): FDE `0x5242f10..0x52431ea` (`BTreeMap<u64, ()>::drop`)
  - `+1735, +1765` (`R_X86_64_PC32`): `.data.rel.ro` location `0x64a3718` (`navigate.rs:534:47`)
  - `+1750, +1780` (`R_X86_64_PC32`): `.data.rel.ro` location `0x64a2068` (`navigate.rs:161:36`)
  - `+1741, +1756, +1771, +1786` (`R_X86_64_GOTPCREL`): GOT slot `0x64df830` -> `0x1680c10` (`unwrap_failed`)
  - `+1817` (`R_X86_64_PLT32`): PLT `0x63f0a50` (`_Unwind_Resume@plt`)
  - `+1823` (`R_X86_64_GOTPCREL`): GOT slot `0x64df4c0` -> `0x1680cab` (`panic_in_cleanup`)

## Root Cause of the 4-Byte Reload Swap (`+0x5f0..+0x5fa`)

The prior packet (`RE-010-i3924-group-reloads`) matched `1,825 / 1,829` placed
bytes and the complete unwind record, differing only at `+0x5f2, +0x5f4, +0x5f7,
+0x5f9`: the two adjacent 5-byte stack reloads at the inner-loop exit block were
emitted as `mov rcx, [rsp+0x30]; mov rax, [rsp+0x28]` (`488b4c2430488b442428`)
instead of `#115`'s `mov rax, [rsp+0x28]; mov rcx, [rsp+0x30]`
(`488b442428488b4c2430`).

Inspecting LLVM IR and MachineIR (`phi-node-elimination` -> `register-coalescer`
-> `greedy` -> `virtregrewriter`) isolated the exact mechanism:

1. Both reloads come from PHI-elimination copies in the inner-loop exit edge
   targeting the outer loop header, folded into reloads of `%stack.10` (`[rsp+0x28]`,
   previous-row pointer `rax`) and `%stack.9` (`[rsp+0x30]`, `VecDeque::Iter` end
   pointer `rcx`).
2. Because `L1Map::Iter` is an enum union, LLVM `SROA` splits its iterator state
   in two stages (`sroa.7` -> `sroa.7.sroa.11`), inserting those PHIs at the top
   of the outer loop header *above* any single-stage scalar `previous` alloca
   already promoted earlier.
3. In [`groups.rs`](groups.rs) (`#![forbid(unsafe_code)]`), holding the
   previous-row slot alongside `rows.iter()` in `#[repr(C)] struct State<I>` with
   a provably-zero index `(assets.len() >= isize::MAX as usize) as usize`
   (always `0` for any valid `BTreeSet<u32>`) delays `SROA` promotion of the
   previous-row slot until after `L1Map::Iter` sub-fields are promoted in
   ThinLTO, placing the previous-row PHI first in the outer loop header. LLVM
   eliminates the index completely and emits `mov rax, [rsp+0x28]` before
   `mov rcx, [rsp+0x30]` at `+0x5f0..+0x5fa`, matching all `1,765 / 1,765`
   non-relocation bytes on both `0x523f7f0` and `0x523ff20`.

This also eliminates the `Ok::<_, Infallible>(rows.iter()).as_mut().unwrap().find_map(...)`
wrapper and the `--inline-threshold=225` override from `RE-010-i3924-group-reloads`.
Only `-Cllvm-args=-phi-node-folding-threshold=0` remains (the same flag used by
the merged central sibling `0x262bc00` in `RE-010-i3924-ad23-liquidgroup-selectors`).
This is a clean-room reconstruction choice and does not claim original source
syntax, whole-module equivalence, or whole-node equivalence.

## Controls & Verification

- **Dual clean offline rebuild**: [`build.py`](build.py) compiles two independent
  clean offline passes (`rustc 1.95.0 (59807616e 2026-04-14)`, edition `2024`,
  `-O -Coverflow-checks=yes -Ccodegen-units=16 -Clto=thin -Cllvm-args=-phi-node-folding-threshold=0 --emit=obj`)
  and verifies `pass A == pass B == bodies.bin` (`70735f7616043865...`).
- **Compiler negative controls** (rebuilt during `--rebuild`):
  - `control_gt` (`if assets.len() > 10_000` instead of `if !(assets.len() <= 10_000)`):
    `1,829 B`, fails with `2` non-relocation byte diffs at `[0x3ae, 0x3b3]` on
    both layouts (`cmp r12, 0x2710; ja` vs `#115`'s `cmp r12, 0x2711; jae`).
  - `control_default_phi` (omitting `-Cllvm-args=-phi-node-folding-threshold=0`):
    `1,795 B` (`-34 B`), fails extent check on both layouts.
- **Corruption negative controls** (`--self-test`): rejects `15 / 15` mutations
  (single-byte flips at `+0x0`, `+0x5f2`, `+0x5f4`, `+0x5f7`, `+0x5f9`, `+0x71e`;
  reload swap back to `488b4c2430488b442428`; non-zero relocation placeholder;
  dropped relocation; wrong relocation kind; crossed timed/recording layout;
  tampered LSDA call-site; tampered raw LSDA byte; tampered CFA byte; tampered
  unwind digest).

## Reproduction

Run offline from the repository root on Linux x86-64 (`rustc 1.95.0`, Python
`3.12`, `pyelftools`, `capstone`):

```sh
.venv/bin/python3 -B research/work-items/RE-010-i3924-group-reloads-match/verify.py --rebuild --check --self-test
(cd research/work-items/RE-010-i3924-group-reloads-match && sha256sum -c MANIFEST.sha256)
.venv/bin/python3 -B -m unittest -v tests/test_action_dispatch_group_reloads_match_115.py tests/test_group_reloads_115.py
```

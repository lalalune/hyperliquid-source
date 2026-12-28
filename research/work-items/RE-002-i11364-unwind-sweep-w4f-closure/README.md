# RE-002 #11364 — W4-5f Multi-Component Unwind Closure (foundation, node-runtime, l1-shared)

Part of #11364 (also advances #3906, #3927, #3914). No gate change.

## Scope & Summary

This packet registers **14** genuinely compiled offline `rustc 1.95.0 (59807616e 2026-04-14)` `.eh_frame` / `.gcc_except_table` (LSDA) unwind records for Node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), harvested from existing committed offline-buildable packets with `same_code=True`, `relaxed=True`, and exact `unwind_compare_115.cause` in `("equal", "padding")`:

- **Total newly closed unwind records**: `14` (`11` `equal`, `3` `padding`; `1072` FDE bytes, `443` LSDA bytes across `13` LSDAs)
- **Full-repo ledger coverage** (measured over all `130` committed ledger files at base `bdf0209e0`): `131419` -> `131433` (`+14`, `0` overlap with existing committed ledgers and `0` overlap with prior W4-5 unwind PRs `#65099`, `#66583`, merged `#66786`, `#67075`, and W4-5e `157b1b2bd`)
- **Auto-import**: `tools/unwind_registry.py` automatically discovers `research/work-items/RE-002-i11364-unwind-sweep-*/results.tsv`, requiring zero edits to `research/byte-windows.json`, any shard, `tools/`, `src/`, or `research/progress.json`.

### Component Impact (Base `bdf0209e0`, Full-Repo Ledger Baseline)

| Component | First-Party Before | First-Party After | Dependency Before | Dependency After | Combined Before -> After |
| --- | ---: | ---: | ---: | ---: | ---: |
| `foundation` | `6292 / 6515` | `6294 / 6515` (+2) | `99263 / 100802` | `99271 / 100802` (+8) | `105555 / 107317` -> `105565 / 107317` (+10) |
| `node-runtime` | `755 / 872` | `755 / 872` (+0) | `331 / 380` | `334 / 380` (+3) | `1086 / 1252` -> `1089 / 1252` (+3) |
| `l1-shared` | `771 / 856` | `771 / 856` (+0) | `33 / 46` | `34 / 46` (+1) | `804 / 902` -> `805 / 902` (+1) |

## Verified Records (`14` VAs)

| Start VA | Component | Ownership | Result | Record Digest | FDE B | LSDA B | Source Packet |
| --- | --- | --- | --- | --- | ---: | ---: | --- |
| `0x1534ff0` | `foundation` | `first_party` | `equal` | `4811ddfd75646584` | `84` | `71` | `RE-001-node115-restart-command-builder` |
| `0x1569a60` | `foundation` | `dependency` | `equal` | `6a0007f1adf04a07` | `72` | `12` | `RE-001-node115-foundation-bufwriter-mutex-drop` |
| `0x2967b00` | `foundation` | `dependency` | `equal` | `fe8dcebcd8184dea` | `104` | `0` | `RE-001-i3922-u128-hex-seq-json-2967b00` |
| `0x2cfb930` | `foundation` | `first_party` | `equal` | `f6031866723a319b` | `52` | `26` | `RE-001-node115-l1map-projected-records` |
| `0x3d6dc40` | `node-runtime` | `dependency` | `padding` | `d7e414c0de563e52` | `84` | `28` | `RE-012-i3927-node-runtime-dec24-wave32` |
| `0x4e2a7a0` | `foundation` | `dependency` | `equal` | `9226af08a87f0fb1` | `80` | `33` | `RE-010-node115-array-rows-partial-drop-4e2a7a0` |
| `0x53485b0` | `l1-shared` | `dependency` | `equal` | `8965ea8496d72a97` | `68` | `26` | `RE-001-i3914-hash-set-collect-53485b0` |
| `0x543d2b0` | `node-runtime` | `dependency` | `equal` | `87546e63686fc59f` | `84` | `37` | `RE-012-i3927-node-runtime-1226-peers` |
| `0x564b740` | `foundation` | `dependency` | `equal` | `1276f85a1f334146` | `68` | `45` | `RE-001-node115-rayon-collect-with-consumer-564b740` |
| `0x564bc00` | `foundation` | `dependency` | `equal` | `1276f85a1f334146` | `68` | `45` | `RE-001-node115-rayon-collect-with-consumer-564bc00` |
| `0x5a4a630` | `foundation` | `dependency` | `equal` | `7499047401d29d9a` | `56` | `24` | `RE-001-i3906-foundation-dec24-wave30` |
| `0x5b93830` | `foundation` | `dependency` | `padding` | `0b1b3d43de393f23` | `84` | `32` | `RE-001-node115-map-key-collectors` |
| `0x5b9b0f0` | `node-runtime` | `dependency` | `padding` | `8d606e814de0fcc2` | `84` | `32` | `RE-012-i3927-node-runtime-dec24-wave36` |
| `0x5b9d2b0` | `foundation` | `dependency` | `equal` | `6bfc2ba276df2d0c` | `84` | `32` | `RE-001-node115-row80-key-collectors` |

## Methodology & Honest Limits

- Every record was obtained by compiling the listed committed source packet offline with `rustc 1.95.0`, scanning the emitted relocatable x86-64 ELF objects via `tools/unwind_compare_115.py` (`same_code=True`, `relaxed=True`), and verifying every frame and digest via `tools/unwind_registry.py:validate_unwind_record`.
- Captured binaries (`artifacts/node/115/hl-node`, `artifacts/visor/captured/hl-visor`) are read-only static inputs and are never executed.
- Remaining missing unwinds belong to relocation-only packets, exact-copy registrations, or Cargo harnesses requiring external crates/fixtures outside this packet's offline scope and are left honestly open for follow-up.

## Verification Commands (from repo root)

```bash
(cd research/work-items/RE-002-i11364-unwind-sweep-w4f-closure && sha256sum -c MANIFEST.sha256)
.venv/bin/python3 -B research/work-items/RE-002-i11364-unwind-sweep-w4f-closure/verify.py --check --self-test
.venv/bin/python3 -B -m unittest -v tests/test_unwind_sweep_w4f_closure_115.py
```

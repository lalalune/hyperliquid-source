# RE-002 #11364 Wave 6: Unified Unwind Data-Window Closure (`.eh_frame`, `.eh_frame_hdr`, `.gcc_except_table`)

- **Component ID**: per record, the owner of the function's registered `.text` window (or compiled Rust origin owner for orphan LSDA copies; see [summary.json](summary.json))
- **Target release and full SHA-256**: Linux x86-64 `hl-node` `#115` (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Claim status**: observation. Part of `#11363`. Part of `#11364`. No gate change. Static parsing and offline verification only; captured binaries are never executed.
- **Base commit**: standalone on `bdf0209e0` (`0` overlap with all existing data-window shards).
- **Shard**: [`research/data-windows/unwind-data-windows-w6.json`](../../data-windows/unwind-data-windows-w6.json) (`2,913` windows, `3,293` records, `+132,516` B total).
- **Scope included**: four strictly disjoint, zero-overlap closure layers over open `.eh_frame`, `.eh_frame_hdr`, and `.gcc_except_table` bytes of node `#115` derived solely from committed `rustc 1.95.0` compiled unwind packets and proven CFI/layout/header/fill/copy rules.
- **Scope excluded**: functions without a registered exact-extent `.text` window (except orphan Rust LSDA copies matching a compiled Rust origin under the `w21` rule), C++ `.gcc_except_table` region (`0x405c1c..0x4303e4`), open records without committed compiled bytes or a matching CFI rebuild, and any whole-section or whole-ELF claim.

## Section Coverage Delta on `bdf0209e0`

| Section | Section bytes | Before (`bdf0209e0`) | Wave 6 added | After Wave 6 | Remaining open | Records | Windows |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `.eh_frame` | `7,803,772` | `7,664,652` (`98.2173%`) | **`+40,840`** | `7,705,492` (`98.7406%`) | `98,280` | `1,421` | `1,379` |
| `.eh_frame_hdr` | `1,082,516` | `1,071,940` (`99.0230%`) | **`+3,184`** | `1,075,124` (`99.3171%`) | `7,392` | `398` | `363` |
| `.gcc_except_table` | `2,900,276` | `2,480,200` (`85.5160%`) | **`+88,492`** | `2,568,692` (`88.5672%`) | `331,584` | `1,474` | `1,171` |
| **Total** | **`11,786,564`** | **`11,216,792`** (`95.1659%`) | **`+132,516`** | **`11,349,308`** (`96.2902%`) | **`437,256`** | **`3,293`** | **`2,913`** |

## Layer Breakdown

| Layer | Section | Records | Added bytes | Source / method |
| --- | --- | ---: | ---: | --- |
| `L1-compiled-fde` | `.eh_frame` | `129` | `16,396` | Direct compiled `rustc 1.95.0` FDEs from `136` curated committed packets in [sources.txt](sources.txt); link fields (`P - C`, `S - P`, `L - P`) computed from addresses |
| `L1-compiled-lsda-ptr` | `.eh_frame` | `512` | `2,048` | Open 4-byte LSDA pointers left open by `w14`/`w15`/`w20`, closed only where curated Layer 1 provides both a matching full compiled FDE and a verified LSDA |
| `L1-compiled-lsda` | `.gcc_except_table` | `1,188` | `85,052` | Direct compiled `rustc 1.95.0` exception tables (+ `.p2align 2, 0x0` zero fill) from curated committed unwind packets and `verify.py` (`FROM_OBJECT`) records |
| `L2-cfi-synth` | `.eh_frame` | `345` | `20,656` | Unchanged `w14`/`w15`/`w20` machine-code CFI rebuild (`_Unwind_Resume` LSDA rule + `LastInSection` 4-byte padding) on post-`w20` registered `.text` windows |
| `L2-layout-lsda-ptr` | `.eh_frame` | `435` | `1,740` | Unchanged `w20` monotonic layout-chain LSDA pointer prediction over Layer 2 and previously open `w14`/`w15`/`w20` FDEs, extended by Layer 1 tables |
| `L3-hdr-catchup` | `.eh_frame_hdr` | `398` | `3,184` | Unchanged `w2`/`w19` search-table rule `(initial_location - H, fde_address - H)` decoded from registered `.eh_frame` source bytes |
| `L3-lsda-fill` | `.gcc_except_table` | `204` | `572` | Unchanged `w13` rule: 1–3 trailing zero bytes (`.p2align 2, 0x0`) after registered Rust LSDA tables whose FDE is wholly registered under `rust_eh_personality` |
| `L4-lsda-copy` | `.gcc_except_table` | `82` | `2,868` | Unchanged `w21` rule: `36` FDE-named and `46` orphan Rust LSDA copies (+ zero fill) matching compiled Rust FDE-named origins (all-zero type entries) |
| **Total** | all 3 sections | **`3,293`** | **`132,516`** | Zero overlaps (internal and external); 100% raw-equal to node `#115` |

## Provenance, Method, and Limits

- **No target-byte copying**: Every byte in [fde.bin](fde.bin), [hdr.bin](hdr.bin), and [lsda.bin](lsda.bin) is generated deterministically from curated committed `rustc 1.95.0` compiled records ([sources.txt](sources.txt)), machine-code CFI synthesis (`w14`/`w15`), deterministic address arithmetic (`P - C`, `S - P`, `L - P`, `D - P`, `init - H`, `fde - H`), `.p2align 2, 0x0` zero fill (`w13`), or compiled Rust LSDA origins (`w21`). Node `#115` is read only as a static oracle for placement and raw equality verification.
- **Sparse-worktree compatibility**: [register.py](register.py) reads upstream committed inputs from disk when present and falls back cleanly to `git cat-file --batch` against `HEAD`, so `--check`, `--self-test`, and `--rebuild` work identically in both sparse worktrees and full checkouts.
- **Limits**:
  - Open FDEs (`98,280` B) are dominated by functions whose `.text` window is not yet registered (`760` FDEs / `80,420` B) plus open FDEs whose CFI rebuild is refused or differs and whose committed unwind ledger has no `records.json` bytes yet.
  - Open `.gcc_except_table` bytes (`331,584` B) are dominated by tables of unregistered `.text` functions (`~133` KB), open C++ region bytes (`~18` KB), orphan Rust tables without a compiled origin yet, and open `equal`/`padding` ledgers whose upstream sweep packets only committed `results.tsv` hashes rather than compiled record bytes.
  - For `L4-lsda-copy` (`82` tables, `2,868` B), the copy relation rests on equal compiled Rust LSDA bytes (not a code match), identical to `RE-002-i11364-elf-layout-data-w21-lsda-copies`.

## Verification

```sh
p=research/work-items/RE-002-i11364-unwind-data-windows-w6
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -O -B "$p/register.py" --check
python3 -O -B "$p/register.py" --self-test
python3 -O -B "$p/register.py" --rebuild
python3 -O -B -m unittest tests/test_unwind_data_windows_w6_115.py -v
```

[offline.log](offline.log) records the deterministic dual rebuild (`--rebuild`), `--check`, `--self-test` (`10/10` fail-closed corruption controls rejected across all 4 layers), `tools/byte_progress.py` `compare_data()` validation, zero-overlap audit, `tests/test_committed_evidence_text.py` (`0` faults), and the unit test pass.

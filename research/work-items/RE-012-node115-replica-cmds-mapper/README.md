# RE-012 (issue 3927): node 115 replica_cmds height mapper 0x595b520, startup.rs:376/384 (PARTIAL)

- Component: node-runtime (node/src/startup.rs). Target: node 115 hl-node, SHA-256 a6e2897c...5301.
- FDE 0x595b520..0x595bc3a (1818 B). Location 0x64b6850 = node/src/startup.rs 376:21 (date-dir listing),
  Location 0x64b6868 = startup.rs 384:19 (line count of the newest file).
- Status: PARTIAL. 415 target instructions, 414 model instructions, 403 align (raw and with stack displacements
  masked). 7 residual hunks from two local differences (below). No byte window is registered. The identity gate is unchanged.
- Caller: 0x595b1a0 (startup.rs:364), modelled in RE-012-node115-replica-cmds-height, whose height_of stand-in this packet
  replaces. Static semantics of both functions: RE-008-replica-cmds-last-height-115.
- Toolchain: rustc 1.95.0, release, ThinLTO, overflow checks, codegen-units 4, -Zshare-generics=no,
  tikv-jemallocator 0.6.0, anyhow 1.0.86 (vendored). LimitedDisplay is copied from src/node115-base. The captured binaries were not executed.
- Numbers come from records.json (verify.py --check) and offline.log (fresh build, check, and experiments.sh output).

## Model (model/node/src/startup.rs)

    pub fn height_of(dir: &str) -> anyhow::Result<u64> {
        let date_dirs = ext::list_dir(dir)?;
        let Some(date_dir) = date_dirs.last() else {
            return Err(hl_err!("no date_dirs {}", dir));
        };
        let Some(fln) = ext::list_files(date_dir)?.into_iter().rev().find(|f| !f.ends_with(ext::LZ4_EXT)) else {
            return Err(hl_err!("no non-zipped flns {}", date_dir));
        };
        let name = std::path::Path::new(&fln).file_name().and_then(|n| n.to_str()).unwrap_or(&fln);
        let start: u64 = name.parse()?;
        let count = ext::line_count(&fln)?;
        Ok(start.saturating_add(count))
    }

- hl_err!(...) = anyhow!("{}", LimitedDisplay(format_args!(...))).
- ext::list_dir (track_caller, GOT 0x64e0968 -> 0x1501290), ext::list_files (GOT 0x64e09d0 -> 0x15021d0, no Location)
  and ext::line_count (track_caller, GOT 0x64e0958 -> 0x1500e50) are stand-ins; their bodies are not compared.
  ext::LZ4_EXT is a static in the ext crate (see the literal-lz4-suffix row).

## Observations (binary)

- BTreeSet::last: root null check, descent through child pointers at node +0x118 with length at +0x112, last key at
  node + len*24 - 0x10 (0x595b5c0..0x595b68a).
- Both error messages are formatted with outer template 0x43b857 (one {} argument) whose argument is an fmt::Arguments
  shown through the LimitedDisplay adapter 0x582a220, then alloc::fmt::format (GOT 0x64df6e8) and anyhow Error::msg
  (0x4ece230). Inner templates: 0x44ea70 no date_dirs {} (arg <&str as Display>), 0x439085 no non-zipped flns {}
  (arg <&String as Display>).
- The newest-file walk calls next_back 0x5152d00 in a loop and drops names whose last 4 bytes equal the .lz4 bytes
  loaded from 0x459e84 (mov eax, [rip]; cmp eax, [r14+r15-4]); an immediate compare would mean the literal is visible
  to the function.
- The remaining iterator is drained (0x51ded00) separately on the found and the not-found path, before the error is
  formatted: the temporaries of the let-else initializer are dropped before the else block.
- Path::file_name (Components::next_back via GOT 0x64e0938, Normal tag 9), core::str::from_utf8 (GOT 0x64dfca8 ->
  0x16815e0); on failure the whole name is parsed. u64::from_str is inlined (leading +, radix 10, jo on overflow);
  the ParseIntError goes to 0x4ece7b0. The result is start + count saturating at u64::MAX.

## Inferences (experiments.sh; one build per row in offline.log)

| Variant | aligned / 415 | hunks |
| --- | --- | --- |
| committed model (let-else on find, static suffix) | 403 | 7 |
| find in its own let, then let-else | 315 | 45 |
| literal ".lz4" suffix | 400 | 9 |
| file name via match / from_utf8 Err-first | 403 | 7 |
| file name via is_err + unwrap | 297 | 49 |
| checked_add.unwrap_or(MAX) / overflowing_add / u128 min | 403 / 403 / 403 | 7 |
| line_count(..).map(saturating_add) | 291 | 71 |
| codegen-units 1 / 2 / 16 | 380 / 274 / 403 | 17 / 51 / 7 |

## Residual (cause unknown)

1. File-name selection (hunks 0-4). Node 115 tests the from_utf8 Result tag with cmp dword [buf], 1 and branches,
   tail-duplicating the empty-string check into the Ok block at the end of the function. The model loads the i64
   tag, truncates it to i1 (cmp byte [buf], 0) and selects (ptr, len) before one shared check. In the model IR before
   codegenprepare these are two selects on trunc nuw i64 to i1. The source variants in the table do not change this.
2. Saturating add (hunks 5-6). Node 115 emits cmovae r15, r12 twice and places the add before the drop of the file
   name String; the model has one cmovae after the drop. None of the arithmetic variants reproduce the duplicate.
- Everything else aligns, including stack offsets, landing pads, the B-tree descent, the drain loops and both
  error-format sequences.

## Reproduce

    bash research/work-items/RE-012-node115-replica-cmds-mapper/build.sh OUT
    python3 -B research/work-items/RE-012-node115-replica-cmds-mapper/verify.py --model OUT/hl --check
    python3 -B research/work-items/RE-012-node115-replica-cmds-mapper/verify.py --check
    bash research/work-items/RE-012-node115-replica-cmds-mapper/experiments.sh OUT2
    python3 -m unittest tests.test_node_runtime_replica_cmds_mapper_115

# RE-012 (issue 3927): node 115 startup.rs:364 last applied height from replica_cmds 0x595b1a0 (PARTIAL)

- Component: node-runtime (node/src/startup.rs). Target: node 115 hl-node, SHA-256 a6e2897c...5301.
- FDE 0x595b1a0..0x595b512 (882 B). Location 0x64b6838 = node/src/startup.rs line 364 col 19 (the listing call).
- Status: PARTIAL. 212 target instructions, 209 model instructions, 193 align (raw and with stack displacements
  masked; stack offsets already agree). The 5 residual hunks come from one block-layout choice (below).
  No byte window is registered. The identity gate is unchanged.
- Earlier static mapping of this function and its mapper: RE-008-replica-cmds-last-height-115 (semantics only, no model).
- Toolchain: rustc 1.95.0, release, ThinLTO, overflow checks, codegen-units 4, -Zshare-generics=no,
  tikv-jemallocator 0.6.0, anyhow 1.0.86 (vendored), the repository crate src/global-constants (STATIC_CONFIG).
  The captured binaries were not executed.
- Numbers come from records.json (verify.py --check) and offline.log (fresh build, check and experiments.sh output).

# # Model (model/node/src/startup.rs)

    pub fn last_applied_height() -> anyhow::Result<u64> {
        let dir = format!("{}/data/{}", global_constants::STATIC_CONFIG.cham_dir, REPLICA_CMDS);
        let dirs = ext::list_dir(&dir)?;
        let heights: Vec<anyhow::Result<u64>> = dirs.into_iter().rev().take(5).map(|d| height_of(&d)).collect();
        heights.iter().flatten().copied().max().ok_or_else(|| anyhow!("no end heights found {heights:?}"))
    }

- ext::list_dir stands in for the storage listing 0x1501290 (track_caller, called through GOT 0x64e0968, returns
  Result<BTreeSet<String>>). height_of stands in for the mapper 0x595b520; neither body is compared here.
- other_errs only exists so that anyhow::__private::format_err has several literal-branch callers in the codegen unit.

# # Observations (binary)

- The LazyLock check reads Once state at +0x50 of 0x64f06c0 (GOT 0x64e0918) and formats cham_dir at +0x18 with
  template 0x448b77 ({}/data/{}). The second argument is a static &str at 0x64b6828 (replica_cmds, 12 bytes), so
  the name is not a literal in format! (a literal is folded into the template; variant literal-dir-name).
- The take(5) count is the immediate 5 stored at 0x595b2b9. Vec::from_iter is the direct call 0x5accff0.
- The maximum is taken over u64 values (cmovbe on values, 0x595b3a7), not over references.
- The error path calls 0x5966e00 (an out-of-line copy of anyhow::__private::format_err) with template 0x439f32
  and the Vec Debug formatter 0x5b3e6e0. That is the single-literal branch of anyhow!, so the message uses an
  inline capture: anyhow!("no end heights found {heights:?}").

# # Inferences (supported by experiments.sh; one build per row in offline.log)

| Variant | aligned / 212 | hunks |
| --- | --- | --- |
| committed model (flatten().copied().max(), inline capture) | 193 | 5 |
| filter_map(as_ref().ok().copied()).max() | 161 | 17 |
| filter_map(as_ref().ok()).max().copied() | 156 | 17 |
| anyhow! with positional {:?} argument | 100 | 46 |
| literal "replica_cmds" in format! | 189 | 6 |
| no second literal-branch anyhow! caller | 190 | 7 |
| let-else + bail! | 171 | 22 |
| codegen-units 2 / 16 | 42 / 193 | 19 / 5 |
| lto fat / off | 96 / 39 | 55 / 24 |
| -Cllvm-args=-tail-dup-size=8 (diagnostic) | 193 | 5 |
| -Cllvm-args=-tail-dup-placement-threshold=8 (diagnostic) | 193 | 5 |

# # Residual (unknown cause)

- Node 115 tail-duplicates the dir-drop check (mov rsi,[rsp+0x28]; test rsi,rsi) into the Err return of the
  listing call, so that path falls through into the String dealloc and the epilogue (0x595b231..0x595b262). The
  end path keeps its own copy (jne 0x595b241; jmp 0x595b24c). The model jumps from the Err path to one shared
  copy and lays the epilogue out at the end. Everything else, including stack offsets, landing pads and the
  loops, aligns. The two tail-duplication thresholds above do not change the choice, so the cause is probably
  block frequencies (for example a different branch weight on one of the converging paths). It is not identified.

# # Reproduce

    bash research/work-items/RE-012-node115-replica-cmds-height/build.sh OUT
    python3 -B research/work-items/RE-012-node115-replica-cmds-height/verify.py --model OUT/hl --check
    python3 -B research/work-items/RE-012-node115-replica-cmds-height/verify.py --check
    bash research/work-items/RE-012-node115-replica-cmds-height/experiments.sh OUT2
    python3 -m unittest tests.test_node_runtime_replica_cmds_height_115

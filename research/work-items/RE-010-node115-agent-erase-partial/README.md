# RE-010 #3914: agent-tracker first-match erase 0x3be79a0 — PARTIAL rebuild (1131/1141 non-relocation bytes)

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Function: FDE `[0x3be79a0, 0x3be7e79)` (1241 B), component `l1-shared`, panic Location `l1/src/agent_tracker.rs:137:48`
(the `Vec::remove` assertion). Semantics were mapped earlier in `RE-001-node115-agent-erase-source`. Nothing is executed.

Status: **partial, not a match.** No byte window is registered. `verify.py` builds `harness/` twice with Rust 1.95.0 and
compares the probe symbol `erase_3be79a0` with the target body:

| measure | value |
| --- | --- |
| size | 1241 = 1241 |
| relocation fields (25 x 4 B) | all bound: same callees, GOT slots, GLOB_DAT names, constants, Location line/col |
| non-relocation bytes equal | 1131 / 1141 |
| remaining difference | 10 bytes at +0x387..+0x395: load order of one 12-byte `NaiveDateTime` copy after the `unwrap_or(MAX)` select |

The script pins the exact difference set (`EXPECTED_DIFF`). If a later change makes the body match, `verify.py`
fails on purpose so the packet can be promoted to an identity packet with a registry row.

## Observations (binary-backed, in offline.log / records.json)

- Arguments: `rdi` sret `Result<(), E>` (Ok tag 0x1a2, Err tag 0x5c), `rsi` tracker, `rdx` `&User`, `rcx` `&NaiveDateTime`,
  `r8`/`r9` name `&str`.
- Calls bound by verify.py: IndexMap hash `0x4717440` (twice), hashbrown find `0x3ee6c20`, `RefMut::insert_unique` `0x3ec6620`,
  `BTreeMap::insert` `0x3900d60`, `IndexMapCore::insert_full` `0x3eca790`, BTreeMap drop `0x392ffe0` (twice);
  GOT calls to `0x15ed960` (f64 seconds -> Duration helper), `NaiveTime::overflowing_add_signed` `0x162a9a0`,
  `NaiveDate::add_days` `0x16290d0`, `sdallocx`, `panic_bounds_check`, `Vec::remove::assert_failed` `0x141e31e`,
  `panic_in_cleanup`; GLOB_DAT `bcmp`, `memmove`; constants 6.0 at `0x458e08` and `NaiveDateTime::MAX` at `0x4679d0`.
- The two indexmap bounds-check Locations are `z_vendor/indexmap/src/map/core/entry.rs:202:26` in the target; the
  probe vendored indexmap 2.10.0 gives the same line and column.

## Inferences (what the harness needed; reproduced by the build, not proven unique)

- The address key hashes **only its 20 bytes** (no length prefix): the target hash `0x4717440` calls `Hasher::write`
  once with length 0x14. A fixed-hash style `impl Hash { state.write(&self.0) }` reproduces it; `[u8; 20]` does not.
- `0x15ed960` is an external, non-inlined helper (positive input: `(secs * 1e6).round()` micros). The harness models it
  as `hl_l1s_agerase_util::duration_from_secs_f64` in a separate crate. Its own bytes are not claimed.
- Time: `now.checked_add_signed(TimeDelta::nanoseconds(i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))).unwrap_or(NaiveDateTime::MAX)`,
  written as one expression; the set is built in a block (`let set = { let mut set = BTreeSet::new(); ...; set };`),
  which gives the target stack-slot sharing.
- Inlining split (entry and `IndexMap::insert_full` inlined; hash, find, insert_unique, core insert_full outlined)
  depends on codegen-unit placement. The harness puts the code in `mod agent_tracker` with sibling map users and
  `codegen-units = 5` for the l1 crate. This is a build-environment stand-in, not a claim about the real build.

## Unknowns

- The source form behind the 12-byte copy order (target: 8-byte half first, probe: 4-byte half first).
- Real field names and the unobserved parts of the tracker layout (`head`, `mid`, `Agent::extra` are padding stand-ins).

## Replay

`python3 -B research/work-items/RE-010-node115-agent-erase-partial/verify.py` prints `[1241, 1131, 1141]` (~40 s).
`--write` regenerates `records.json` and `body.bin`. Test: `tests/test_l1_shared_agent_erase_partial_115.py`.

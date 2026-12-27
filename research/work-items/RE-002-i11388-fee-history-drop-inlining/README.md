# RE-002 #11388: out-of-line drops in the node #115 fee-history poll 0x2a1fd20 (negative result)

- Component ID: `evm-rpc` / private fork `reth-rpc-eth-types` (#11388 item "compare `0x2a1fd20`")
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (105,896,032 bytes)
- Source commit / reference commit: harness copied from this lane's round-3 model of `0x2a1fd20`
  (it follows published reth and alloy source, see "Origin of the source"), with one change: the table
  triple `Table`/`Tables` moves to the separate `ext` crate. Round 5 adds the `ext` feature
  `concrete_arc`, which gives `Table` the layout of `RE-008-node115-three-table-drop`.
- Claim status: **negative result**. Facts about #115 are observations re-derived from the ELF.
  The roles of the callees are inferred. No configuration below reproduces `0x2a1fd20`, and no
  byte window or progress gate is requested. Round 5 corrects a counting error from round 4 (see
  "Correction").
- Scope included: the poll `0x2a1fd20..0x2a21c6d` (8,013 B, FDE-bounded), its direct callees and
  the table-triple drop `0x29e4c10`. Scope excluded: matching the poll itself, which stays
  uncompared in the registry.

## Origin of the source

Earlier versions of this packet called the harness independently authored, without reth or alloy source. That claim is withdrawn.

| Harness file | Follows | Equal code lines |
| --- | --- | ---: |
| `harness/z_forks/reth-rpc-eth-types/src/fee_history.rs` | reth `crates/rpc/rpc-eth-types/src/fee_history.rs`, `calculate_reward_percentiles_for_block` | 19 of 31 |
| `harness/evm_rpc/src/reth_rpc_helpers_copied.rs` | reth `crates/rpc/rpc-eth-api/src/helpers/fee.rs`, `fee_history` | 26 of 65 |
| `harness/src/lib.rs` | type definitions and fee helpers of reth-chainspec, alloy-eips, alloy-consensus, alloy-rpc-types-eth and alloy-hardforks | 93 of 263 |

Compared with reth v2.4.1 (https://github.com/paradigmxyz/reth), alloy 2.5.0 and alloy-hardforks 0.4.12. The counts leave out white space, comments, attributes and very short lines. The node's exact reth revision is not established. How the
text came into the harness is not recorded.
reth, alloy and alloy-hardforks are MIT OR Apache-2.0. The MIT texts are in [harness/](harness/LICENSE-reth-MIT) and the adapted parts keep
those terms. `harness/evm_rpc/src/evm_rpc.rs` and `harness/ext` show no such overlap (1 of 21 and 0 of 36 lines), nor do the models
in the subfolders. The negative result does not depend on the origin.

## Question

The round-3 probe of `0x2a1fd20` reproduces all 9 Location pairs, but it reaches only a
register-insensitive similarity of 0.748. A main divergence is drop glue. #115 calls the drops out
of line, and the probe inlines them. This packet tests one bounded question: does any of the
following reproduce the out-of-line drops?

- moving the dropped type into another crate
- the codegen-unit count
- the optimisation level
- shared generics

## Reproduce

```sh
p=research/work-items/RE-002-i11388-fee-history-drop-inlining
python3 -B $p/verify.py            # #115 facts and record checks (seconds)
python3 -B $p/verify.py --build    # also rebuilds the 9 probe configurations (cargo +1.95.0, offline, ~5 min)
(cd $p && sha256sum -c MANIFEST.sha256)
```

`verify.py --build` was run after `--write` and reproduced all nine probe records exactly (two
builds per configuration). Every build also passes `-Cremark=inline`. That flag prints LLVM's
inlining decisions and does not change code generation. `verify.py` keeps the decisions about
`drop_in_place<Tables>` as `tables_drop_inline_remarks`.

Toolchain: `rustc 1.95.0 (59807616e 2026-04-14)`, `lto = "thin"`, `overflow-checks = true` and
`-Csave-temps`. The probe is linked against the `harness/Cargo.lock` registry crates from the
local cache: bytes 1.11.1, once_cell 1.21.4 and tikv-jemallocator 0.6.0. Build output goes to
`work/RE-002-i11388-fee-history-drop-inlining/`. The probe is never executed.

## Evidence from #115 (observation, `records.json` `target_facts`)

- The poll `0x2a1fd20` is 8,013 B and decodes to 1,508 instructions ending at its FDE end. It has
  19 distinct direct callees and 28 `sdallocx` calls through GOT `0x64df4a0`
  (RELATIVE `0x635de30`).
- The poll calls seven drops or helpers out of line at least twice each. The roles are inferred:

| Callee | FDE size | Calls from the poll | Role (inferred) |
| --- | ---: | ---: | --- |
| `0x29e4c10` | 190 | 2 | `drop_in_place` of the table triple |
| `0x29eaf30` | 785 | 2 | drop of the fee-history coroutine (state byte `+0x2a0`; calls `0x29e4c10`, `0x29e7380`, `0x29f1000`) |
| `0x29e7380` | 235 | 2 | drop of the range awaitee |
| `0x29ef330` | 388 | 2 | drop of the error enum (tag byte, 0x24-entry jump table) |
| `0x230e6e0` | 555 | 4 | drop of a stored block row |
| `0x2310540` | 239 | 2 | drop of a Vec of 0x50-byte elements |
| `0x14258d0` | 4,108 | 2 | out-of-line arithmetic helper |

- The table-triple drop `0x29e4c10` frees three `Vec<u8>` buffers through `sdallocx`. It
  decrements three `Arc` counts at `+0x18`, `+0x40` and `+0x68`, and calls `Arc::drop_slow`
  three times (two calls and one tail jump) through GOT `0x64e20f0`. That slot holds RELATIVE
  `0x1697b60`, which lies outside the `0x29e....`-`0x2a2....` region of the `evm_rpc` code. On
  unwind it drops the remaining fields through `0x29f5570` (50 B) twice and resumes.

## Probe results (`records.json` `probe`)

| Configuration | Poll size | Skeleton ratio | `sdallocx` | `Tables` drop calls | GOT `drop_slow` | Out-of-line `Tables` drop body |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| #115 target | 8,013 | 1 | 28 | 2 | 0 | `0x29e4c10`, 190 B |
| `ext` crate, cgu 4 | 7,862 | 0.7481 | 33 | 1 | 0 (3 direct) | 187 B, differs |
| `ext` crate, cgu 1 | 8,210 | 0.5143 | 23 | 2 | 0 | 184 B, differs |
| `ext` crate, cgu 16 | 7,862 | 0.7481 | 33 | 1 | 0 (3 direct) | 187 B, differs |
| `ext` crate, opt-level 2, cgu 4 | 9,105 | 0.4255 | 19 | 1 | 0 (3 direct) | 376 B, differs |
| `ext` crate, opt-level s, cgu 4 | 6,723 | 0.3766 | 1 | 2 | 0 | 83 B, differs |
| `ext` crate, `-Zshare-generics=yes` (RUSTC_BOOTSTRAP), cgu 4 | 9,246 | 0.4524 | 19 | 1 | 0 (3 direct) | 415 B, differs |
| round 5: `concrete_arc`, cgu 4 | 7,862 | 0.7474 | 33 | 1 | 3 | 190 B, **0 non-relocation mismatches** |
| round 5: `concrete_arc`, cgu 4, `-Cllvm-args=-inline-threshold=180` (diagnostic) | 7,462 | 0.7633 | 28 | 2 | 0 | 190 B, 0 mismatches |
| round 5: `concrete_arc`, cgu 4, `-Cllvm-args=-inline-threshold=200` (diagnostic) | 7,696 | 0.7725 | 31 | 1 | 3 | 190 B, 0 mismatches |

The skeleton ratio is a `difflib` ratio over capstone instruction streams with registers and
immediates replaced. It is a similarity measure, not a match criterion. In the round-3 harness,
where `Tables` stays in the probe crate, cgu 4 gave the same 7,862 B, ratio 0.7481 and call
counts. That run is recorded here from the lane's work log and is not rebuilt by `verify.py`.

## Correction (round 5)

Round 4 reported "Tables drop calls 0" for every configuration and concluded that no
configuration emits an out-of-line call to `drop_in_place<Tables>`. That was a counting error.
Calls to local drop glue are relocated against the section symbol `.text.<mangled name>`, and the
round-4 `build()` classified only named symbols, so it missed those calls. `symbol_name()` now names
a section symbol by its section. With the fix, cgu 4, cgu 16, opt-level 2 and shared generics call
the `Tables` drop once, and cgu 1 and opt-level s call it twice. The other counts in the table
also include section-symbol calls now. The poll sizes and skeleton ratios of the six round-4
configurations are unchanged, and none of them is a match, so the negative result stands.

## Round 5: `Table.db` as an `Arc` of a concrete type from another crate

Question: does the layout of `RE-008-node115-three-table-drop` keep `0x29e4c10` out of line? That
layout is a prefix buffer, an `Arc<PersistentShardKvStore>` whose `drop_slow` is instantiated in
`ext`, and a kind byte.

- Observation (`concrete_arc_cgu4`): the probe's out-of-line `drop_in_place<Tables>` is 190 B. All
  of its non-relocation bytes equal `0x29e4c10`, and it reaches `Arc::drop_slow` through a GOT slot,
  as #115 reaches `0x1697b60` through `0x64e20f0`. The `Arc<dyn Any>` layout of round 4 gives
  83-415 B bodies, and none of them is equal. So the callee now matches #115 (`0x29e4c10` was
  already registered by `RE-008-node115-three-table-drop`; this packet registers nothing).
- Observation: the poll still inlines the `Tables` drop on its normal path. The poll size stays
  7,862 B. LLVM's remark gives the reason. `drop_in_place<Tables>` costs 190 against threshold 250
  in the `blocks_range` poll and in the `blocks_range` future drop, so it is inlined in both. At
  the cold sites (threshold 45) it is not inlined. #115 keeps it out of line in both places: the
  poll calls `0x29e4c10` twice, and the `blocks_range` future drop `0x29e99b0` tail-calls it.
- Diagnostic: below the `Tables` cost, at `-inline-threshold=180`, the poll's out-of-line drops
  match #115's callee multiset exactly. The counts are `Tables` 2, fee-history future drop 2,
  `blocks_range` future drop 1, range awaitee 2, `EthApiError` 2, `Block` 4, `Vec<Log>` 2,
  `fake_exponential` 2, and one call each to the three Vec drops. There is no `Arc::drop_slow`
  call, and there are 28 `sdallocx` GOT calls, as in #115. `verify.py` checks this mapping. At
  threshold 200, which is above the `Tables` cost, the Tables drop is inlined again. The poll
  still differs at threshold 180: it is 7,462 B against 8,013 B, with skeleton ratio 0.7633. The
  differences are outside drop glue, for example the inlined `RawVec::grow_one` calls.
- Inference: the callee bodies are equal, so #115's out-of-line calls are decided at the call
  sites. Either #115's effective inline threshold at these sites is below 190, or #115's call-site
  costs differ. Possible causes are non-default LLVM inlining flags, profile-guided thresholds
  (cold call sites get 45), or a different caller IR. This packet does not establish which one.
  The threshold-180 builds are diagnostics, not a claim about #115's build flags.
- Also tested ad hoc in the lane harness and not recorded: moving `#[global_allocator]` into the
  upstream crate leaves the poll unchanged (7,862 B, 0.7474).

## Results and limitations

- **Negative.** No configuration reproduces `0x2a1fd20`. The skeleton ratio is at most 0.7725,
  and no poll is 8,013 B.
- Round 4's hypothesis 1 is tested: concrete `Arc<T>` fields from another crate reproduce the callee
  `0x29e4c10` byte for byte outside relocations. They do not reproduce the out-of-line call at the
  default threshold.
- Hypothesis 2 is not tested: additional callers of the fee-history coroutine drop `0x29eaf30`.
  The single-caller bonus is not the deciding factor for the `Tables` drop. Its remarks show a
  plain cost 190 against threshold 250, and the drop already has several callers.
- `0x2a1fd20` remains uncompared, and no window is registered.

Next question: is #115 a PGO or non-default-inlining build? Test whether other #115 functions with
registered callee bodies also keep cost-below-250 drops out of line where rustc 1.95 at
opt-level 3 inlines them.

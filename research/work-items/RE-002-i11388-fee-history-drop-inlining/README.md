# RE-002 #11388: out-of-line drops in the node #115 fee-history poll 0x2a1fd20 (negative result)

- Component ID: `evm-rpc` / private fork `reth-rpc-eth-types` (#11388 item "compare `0x2a1fd20`")
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (105,896,032 bytes)
- Source commit / reference commit: harness copied from this lane's round-3 model of `0x2a1fd20`
  (independently authored MIT; no reth, alloy or Hyperliquid source), with one change: the table
  triple `Table`/`Tables` moves to the separate `ext` crate.
- Claim status: **negative result**. Facts about #115 are observations re-derived from the ELF.
  The roles of the callees are inferred. No configuration below reproduces `0x2a1fd20`, and no
  byte window or progress gate is requested.
- Scope included: the poll `0x2a1fd20..0x2a21c6d` (8,013 B, FDE-bounded), its direct callees and
  the table-triple drop `0x29e4c10`. Scope excluded: matching the poll itself, which stays
  uncompared in the registry.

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
python3 -B $p/verify.py --build    # also rebuilds the 6 probe configurations (cargo +1.95.0, offline, ~2 min)
(cd $p && sha256sum -c MANIFEST.sha256)
```

`verify.py --build` was run after `--write` and reproduced all six probe records exactly (two
builds per configuration).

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

| Configuration | Poll size | Skeleton ratio | `sdallocx` calls | Out-of-line drop calls kept |
| --- | ---: | ---: | ---: | --- |
| #115 target | 8,013 | 1 | 28 | 7 callees, see above |
| `ext` crate, cgu 4 | 7,862 | 0.7481 | 33 | Block 4, range awaitee 2, `Arc::drop_slow` 3 (direct) |
| `ext` crate, cgu 1 | 8,210 | 0.5143 | 23 | none |
| `ext` crate, cgu 16 | 7,862 | 0.7481 | 33 | as cgu 4 |
| `ext` crate, opt-level 2, cgu 4 | 9,105 | 0.4255 | 19 | as cgu 4, plus 2 other `drop_in_place` |
| `ext` crate, opt-level s, cgu 4 | 6,723 | 0.3766 | 1 | range awaitee 2 only |
| `ext` crate, `-Zshare-generics=yes` (RUSTC_BOOTSTRAP), cgu 4 | 9,246 | 0.4524 | 19 | as cgu 4, plus 2 other `drop_in_place` |

The skeleton ratio is a `difflib` ratio over capstone instruction streams with registers and
immediates replaced. It is a similarity measure, not a match criterion. In the round-3 harness,
where `Tables` stays in the probe crate, cgu 4 gave the same 7,862 B, ratio 0.7481 and call
counts. That run is recorded here from the lane's work log and is not rebuilt by `verify.py`.

## Results and limitations

- **Negative.** The table-triple drop is inlined in every configuration; no configuration emits
  an out-of-line call to `drop_in_place<Tables>`. Moving the type to another crate changes
  nothing at cgu 4. Codegen units 4, 16 and 64 give the same poll; 64 was checked ad hoc and is
  not recorded. Codegen unit 1, opt-level 2, opt-level s and shared generics all move further
  from #115.
- Inference: #115 calls `Arc::drop_slow` through a GOT slot that resolves outside the `evm_rpc`
  code. So #115's `Arc` field types are not the probe's local `Arc<dyn Any>`; their `drop_slow`
  instance is emitted elsewhere. The probe's drop glue is therefore cheaper to inline than #115's,
  and its field types are the next variable to test.
- Untested hypotheses:
  1. Concrete `Arc<T>` fields whose type and drop are defined in another crate.
  2. Additional callers of the fee-history coroutine drop `0x29eaf30`, from other handlers that
     share the block-range coroutine. These would remove LLVM's single-caller inlining bonus.
- `0x2a1fd20` remains uncompared, and no window is registered.

Next question: with `Table.db` as an `Arc` of a concrete type from another crate, and a second
handler awaiting `blocks_range`, does rustc 1.95 keep `0x29e4c10` and `0x29eaf30` out of line?

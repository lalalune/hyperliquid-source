# RE-010 (`#3912`): Offline `#115` Emulation & Parity Closure for Action Delay, Weight Dispatch & MultiSig Prechecks (`0x36c3030`, `0x36c5b00`, `0x41d5c40`, `0x36c5a80`, `0x3d38680`, `0x4d90ee0`, `0x4d915c0`)

- **Component ID**: `action-wire` (`RE-010`), issue [#3912](https://github.com/lalalune/hyperliquid-source/issues/3912).
- **Target binary**: Linux x86-64 node `#115` (`artifacts/node/115/hl-node`, `105,896,032` bytes), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Source base**: `origin/main` `619f06ac4e4e66dc847fef76b4144156ce80cfb5`.
- **Execution safety**: Static ELF byte inspection and offline `tools/x86_115.py` interpretation only. Captured binaries are never executed.
- **Claim status**:
  - **Observations**: exact `.eh_frame` FDE extents for all `30` functions (`7` target FDEs + `22` native helpers + `1` documented leaf stub `0x36c3180`, verified against `tools/x86_115.py` and GNU `readelf --debug-dump=frames`), `10` `R_X86_64_RELATIVE` GOT slots, `3` `R_X86_64_GLOB_DAT` symbols (`memcmp`/`memcpy`/`memmove`), `3` `.rodata` f64 constants (`0x458cd0`, `0x4592b0`, `0x459090`), `5` jump tables (`0x79ae40`, `0x79b850`, `0x79b6e0`, `0x79c3d4`, `0x914e98`), the 92-byte admission class table (`0x79dd60`), the 5-byte `cmpunordsd xmm2, xmm2` instruction at `0x3bf073a` (`f20fc2d203`), `490` offline-emulated vectors (`vectors.jsonl`, including `138` MultiSig cases run identically across both twin copies `0x4d90ee0` and `0x4d915c0`), `504,108` live x86-64 steps, and `857/857` (`100.0%`) reachable-instruction coverage across all `7` target FDEs.
  - **Inferences**: Rust type/module identifiers (`DelayConfig`, `Timing`, `DelayError`, `ActionWeight`, `MultiSigState`, `MultiSigError`) describe observed binary layouts and behavior; upstream private source identifiers are not claimed.
  - **Unresolved / excluded**: unreachable 10-byte alignment padding `nop` after `ret` at `0x36c5b26`, dead 6-instruction `_Unwind_Resume` landing pads in `0x4d90ee0` (`0x4d9159c..0x4d915b1`) and `0x4d915c0` (`0x4d91c7c..0x4d91c91`), and the inner payload recovery dispatcher `0x36c3180` (8,648 B, GOT `0x64e8120`) which is verified statically and hooked as a documented ABI-checked leaf stub here because its 92-arm dispatch and signing digests are already covered natively in `RE-010-node115-action-wire-behavior-emulation`.

## Target `#115` FDEs & Findings

1. **`0x36c3030..0x36c30f0` (`192 B`, `55/55` insns) — 92-arm `DelayConfig::seconds` + recursive MultiSig**:
   - Niche tags `< 0x86` map to index `20` (`VoteGlobal`); jump table `0x79ae40` dispatches `0` (`0.0`), `44` (`4.0`), `3|4` (Cancel/CancelByCloid immediate flag at `+0x20`), `2` (`0x64e8e18 -> 0x41d5c40`), `12` (`0x64e8e10 -> 0x3d29510`), `14` (`0x64e8e20 -> 0x37b9ba0 -> 0x3bf0630`), `52` (looping unwrap via `[rsi+0x20]`), and all other `84` arms (`default_delay` at `[rdx+0x28]`).
   - Note observed under poison testing (`0xA5`/`0x00`/`0xCC`): `0x37b9ba2` inspects Order grouping at `action + 0x58` as a 32-bit `DWORD` (`cmp DWORD PTR [rsi+0x50], 0x3`), not a single byte.
2. **`0x36c5b00..0x36c5b50` (`80 B`, `20/21` insns, `20/20` reachable) — 92-arm `is_cancel` predicate**:
   - Jump table `0x79b850` returns `true` exclusively for indices `3` (`Cancel`) and `4` (`CancelByCloid`), unwrapping arbitrary MultiSig (`52`) depth via `[rdi+0x20]` and mapping niche tags `< 0x86` to index `20` (`false`).
3. **`0x41d5c40..0x41d5ca4` (`100 B`, `29/29` insns) — BatchModify 10k-row `0x158` / ALO cap**:
   - Enforces `len <= 10_000` (`cmp rdi, 0x2711`) *before* inspecting `use_default` (`[rsi+0x18]`), returning tag `0x158` with the batch reference at `[rax+8]` on `len >= 10_001`. For `len <= 10_000`, returns `default_delay` if `use_default != 0` or any 80-byte `ModifyWire` fails `order[9] == 2 && order[0] == 0`, else `0.0` (including empty batches).
4. **`0x36c5a80..0x36c5af8` (`120 B`, `29/29` insns) — 92-arm `ActionWeight` dispatcher**:
   - Jump table `0x79b6e0` dispatches `2|3|4|14` (`max([rdi+0x18], 1)`), `24` (`1 + saturating_add([rdi+0x40], [rdi+0x20]) / 20`), `52` (`0x64e8f98 -> 0x3d38680`), `68` (`0x64e8fa0 -> 0x37bdec0`, covering all 18 `Hip3Deploy` outer tags and all tag-17 MSB-niche variants), and the remaining `85` arms (`1`).
5. **`0x3d38680..0x3d386bf` (`63 B`, `22/22` insns) — recursive MultiSig weight saturation**:
   - Calls back into `0x36c5a80` via GOT `0x64e4f20` on the inner action at `[rdi+0x18]`, floors signature count `[rbx+0x10]` to `>= 1` (`cmp rcx, 1; adc rcx, 0`), performs unsigned 128-bit `mul rcx`, and saturates to `u64::MAX` (`0xffffffffffffffff`) on overflow.
6. **`0x4d90ee0..0x4d915b7` (`1,751 B`, `351/357` insns, `351/351` reachable) & `0x4d915c0..0x4d91c97` (`1,751 B`, `351/357` insns, `351/351` reachable) — 11-step MultiSig precheck precedence twins**:
   - Identical instruction-for-instruction across two state layouts (`+0xb70` offset shift: chain `0xb9a`/`0x170a`, accounts `0x4018`/`0x4b88`, L1 user set `0x978`/`0x14e8`, alias map `0x3b80`/`0x46f0`) and twin known-user helpers (`0x4d907c0`/`0x4d909b0` -> `0x55fedb0`/`0x55feb90`).
   - Exact verified 11-step precedence order:
     1. Inner tag `== 0xba` (`MultiSig`) -> `0x121`
     2. Outer signer 20-byte SIMD equality with `wrapper + 0x34` -> `0x12b`
     3. Admission class `0x36c2030` (`0x79dd60`) `(cls & 6) != 2` -> `0x121`
     4. MultiSig account lookup (`L1Map::BTree` empty/leaf/2-level internal descent AND `L1Map::VecDeque` unwrapped/ring-wrapped via native `0x4554610`) -> `0x123`
     5. Outer signer `is_l1_user` check (`len == 0`, `len == 1` inline SIMD, AND `len >= 2` native SipHash `0x4717440` + `0x45927a0` + SwissTable probe `0x3ed26e0`) -> `0x12c`
     6. Outer signer resolution (`0x4d907c0`/`0x4d909b0`: class 2 keeps outer signer; class 3 resolves alias map via `0x55fedb0`/`0x55feb90` -> `0x5b` on miss, propagating full `0x70`-byte payload)
     7. Resolved outer key membership in `account.authorized` (`0x51d19b0`, including empty `authorized` tree) -> `0x12b`
     8. Signature count `<= 10` -> `0x158` (writes wrapper pointer at `[out+8]`)
     9. Per-signature payload recovery loop via GOT `0x64e8120` (`0x36c3180`, verifying marshalled `inner`, `chain`, `user`, `outer_signer`, `expires_after`, `nonce`, `vault`, and 72-byte `sig_ptr` stride; propagates full `0x70`-byte inner error payload on non-`0x1a2`)
     10. Recovered inner signer membership in `account.authorized` (inline `BTreeSet` leaf/2-level descent — the empty-root branch `0x4d91401`/`0x4d91ae1` only falls through because Gate 7 already verified `resolved_outer` is in `account.authorized`; late unauthorized signer after quorum still fails!) -> `0x12d`; deduplicated insertion via native `0x51d3200` + `0x4c39500`
     11. Distinct recovered inner signer count `>= account.threshold` (outer signer adds no vote; `count == 0` skips recovery loop) -> `0x125` else `0x1a2` + 20-byte `payload_multi_sig_user`; drops temporary `BTreeSet` via native `0x5242510` + `0x51dc470`.

## Rust Parity Closure

- Zero divergences found between `#115` and `src/action-wire/src/{delay.rs,delay/seconds.rs,replay.rs,user/named/multi_sig.rs}`; production Rust remains untouched.
- New differential integration test `src/action-wire/tests/delay_weight_multisig_emulation_115.rs` (`#![forbid(unsafe_code)]`, zero external crates) replays all `490` `#115`-emulated vectors against `DelayConfig`, `classify`, `batch_modify_alo_only`, `ActionWeight`, and `NamedAction::check_multi_sig_payload`.

## Reproduce & Verify

```sh
PATH="/opt/homebrew/opt/binutils/bin:$PATH" python3 -Bu research/work-items/RE-010-i3912-delay-weight-multisig-emulation-115/verify.py --check | diff -u research/work-items/RE-010-i3912-delay-weight-multisig-emulation-115/offline.log -
python3 -O research/work-items/RE-010-i3912-delay-weight-multisig-emulation-115/verify.py --check   # exits non-zero (-O guard)
(cd research/work-items/RE-010-i3912-delay-weight-multisig-emulation-115 && shasum -a 256 -c MANIFEST.sha256)
cargo test --manifest-path src/action-wire/Cargo.toml --offline --locked
cargo test --manifest-path src/action-wire/Cargo.toml --offline --locked --release
cargo clippy --manifest-path src/action-wire/Cargo.toml --offline --locked --no-deps --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --manifest-path src/action-wire/Cargo.toml --offline --locked --no-deps
CARGO_TARGET_DIR=/tmp/hl-node-check-target cargo check --manifest-path src/hl-node/Cargo.toml --offline --locked
```

## Results Summary

| Check | Result |
| --- | --- |
| Exact `.eh_frame` FDEs (`tools/x86_115.py` + GNU `readelf`) | `30 / 30` verified (`7` target, `22` native helpers, `1` documented leaf) |
| Static anchors | `10/10` RELATIVE GOT, `3/3` GLOB_DAT, `3/3` rodata f64, `5/5` jump tables, `92/92` admission classes, `1/1` `cmpunordsd` |
| Emulated vectors | `490` (`159` `delay_cancel`, `11` `batch_modify_direct`, `176` `action_weight`, `6` `multisig_weight_direct`, `138` `multisig_precheck` x2 twins), `504,108` live steps |
| Poison independence (`0xA5` / `0x00` / `0xCC`) | `490 / 490` vectors identical |
| Target reachable instruction coverage | `0x36c3030`: `55/55`; `0x36c5b00`: `20/20` (`20/21`); `0x41d5c40`: `29/29`; `0x36c5a80`: `29/29`; `0x3d38680`: `22/22`; `0x4d90ee0`: `351/351` (`351/357`); `0x4d915c0`: `351/351` (`351/357`) — `857/857` (`100%`) |
| `vectors.jsonl` SHA-256 | `9e99162d6732861d91207b47f614dd15664f17185f2bce67616faedcb56986a2` |
| Surgical ELF mutants (GNU `objdump`-verified, 100% semantic kills) | `28 / 28` KILLED |
| Isolated Rust mutants (`rc == 101`, `test result: FAILED.`) | `19 / 19` KILLED |
| Pure-Rust cross-check (`delay_weight_multisig_emulation_115`) | `490 / 490` vectors PASS (debug & `--release`) |

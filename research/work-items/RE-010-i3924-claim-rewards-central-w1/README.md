# RE-010-i3924-claim-rewards-central-w1

Clean-room MIT Rust (`#![forbid(unsafe_code)]`) reconstruction and ELF relocation verification of **1 uncovered `action-dispatch` (`#3924`, Slice 1 `< 0x4fb0000`) Node `#115` `.eh_frame` FDE (`+1,514 B`, `set=M` router-entry)** against Linux x86-64 `hl-node` `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Matched `#115` FDE (`0` non-relocation diffs)

| VA range | Size | Relocations | Non-reloc diffs | Reconstructed symbol / semantics |
|---|---:|---:|---:|---|
| `0x2bfb830..0x2bfbe1a` | 1,514 B | 28 (112 B) | 0 | Central `claim_rewards` router-entry handler (`set=M`) |

## Observations & Semantics

- Central counterpart of the timed/recording spot reward claim handlers `0x54e2920` / `0x54e3030` (`RE-004-node115-spot-claim-and-moves`): invokes `take_rewards(*user, &state.ledger.meta)?`, computes per-token `scale`, calls `record(ledger, *user, token, 0, amount, scale)`, computes `signed_ntl`, and calls the central row gross/net updater `0x2a8a8e0` out-of-line with `net_override = Some(SignedNtl(0))` (matching `0x2a8a9cd: test r15b, 1; cmovne r14, [rsp+0x18]`), then emits `Event::Claimed` to `state.sink`.
- Built with `rustc 1.95.0`, standard `#115` release profile (`opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 4` on `hl_re004_moves_l1`), 100% offline `--locked` using repo-vendored crates only.

## Verification

- Two isolated fresh builds confirm byte-for-byte determinism (`RUSTFLAGS="-C save-temps"` solely to retain post-ThinLTO ELF object relocations).
- Rust layout test + source negative control (`ctl_wrong_net_override`) + 8 non-relocation byte-flip controls all pass.
- Reproduce: `python3 -O -B -m unittest tests/test_claim_rewards_central_w1_115.py`.

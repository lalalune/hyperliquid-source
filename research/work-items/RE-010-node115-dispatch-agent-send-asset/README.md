# RE-010 #3924 · Three-copy `agent_send_asset` action-dispatch handlers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Independent `#![forbid(unsafe_code)]` MIT Rust reconstruction of all three
copies of the `agent_send_asset` action-dispatch handler in node #115
(central, timed, and recording — `3 × 1,102 B = 3,306 B` total):

| Copy | `.text` FDE | Length | Raw equal | Non-reloc equal | Relocs | `sub_to_master` offset | `validate` | `execute` |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- | --- |
| Central | `0x2c33240..0x2c3368e` | 1,102 | 1,058/1,102 | 1,054/1,054 | 12/12 | `0x3ca0` | `0x2c36330` | `0x2c343b0` |
| Timed | `0x5576c90..0x55770de` | 1,102 | 1,064/1,102 | 1,054/1,054 | 12/12 | `0x3ca0` | `0x557cfa0` | `0x557ac40` |
| Recording | `0x5576840..0x5576c8e` | 1,102 | 1,064/1,102 | 1,054/1,054 | 12/12 | `0x4810` | `0x557d3e0` | `0x55788e0` |

## Established semantics

1. Packs the six `&String` fields of `Action` into a 48-byte `SendArgs<&String>`
   on the stack and calls `validate(state, &args, None)` (taking an owned
   88-byte `Option<EvmExtra>` whose `None` niche zeroes offset 0).
2. Propagates `Err(ActionError)` via the 112-byte `sret` return buffer on
   validation failure.
3. Resolves `from = validated.from_sub.unwrap_or_else(|| *caller)` and maps
   both `from` and `validated.dest` through `user_to_master` against
   `state.sub_to_master: IndexMap<FixedBytes<20>, FixedBytes<20>, RandomState>`
   (at offset `0x3ca0` in central/timed and `0x4810` = `0x3ca0 + 0xb70` in
   recording), calling node #115 `IndexMap::hash` (`0x4717440`, 363 B) and
   `IndexMapCore::get_index_of` (`0x3ed25b0`).
4. Rejects cross-master transfers (`from_master != dest_master`) with
   `ActionError::CrossMaster` (`0x199`), dropping `validated.opt_bytes: Option<Bytes>`
   via its vtable (`call *0x20(%rax)`).
5. Otherwise forwards `(state, caller, validated, Some(action.nonce))` to
   `execute`.

## Verification & Controls

- Built offline with locked vendored `indexmap 2.10.0` (exact panic location
  `indexmap/src/map.rs:762:26` at `0x6493b30`) and `bytes 1.11.1` under
  `rustc 1.95.0 (59807616e 2026-04-14)`, `opt-level = 3`, `overflow-checks = true`,
  `lto = "thin"`, `codegen-units = 4`.
- `bodies.bin` stores the two unplaced post-ThinLTO `.o` function bodies
  (`standard` 1,102 B + `recording` 1,102 B = 2,204 B). Two clean offline builds
  are bit-for-bit identical for both variants.
- Exact `.eh_frame` CFI program match on all 3 FDEs; all 36/36 relocation
  targets resolved and pinned.
- Negative controls: all 3,162/3,162 non-relocation byte bit-flips rejected,
  all 36/36 individual relocation drops rejected, all 3/3 cross-variant swaps
  (`standard` vs `recording`) rejected, plus `--features wrong_offset` (`0x3c98`)
  and `--features inverted_eq` (`==`) build controls rejected.

```sh
python3 -B research/work-items/RE-010-node115-dispatch-agent-send-asset/verify.py
python3 -B research/work-items/RE-010-node115-dispatch-agent-send-asset/verify.py --rebuild
(cd research/work-items/RE-010-node115-dispatch-agent-send-asset && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest -v tests/test_action_dispatch_agent_send_asset_115.py
```

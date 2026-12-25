# RE-007 · #3920 · Which margin modes a deployer can set on HIP-3 assets

What does node #115 check when a deployer sends `setMarginModes`, in which
order, and what does it write?

- Component ID: `dex-registry` (issue #3920), used by `src/hl-node`.
- Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
  All addresses are ELF VAs.
- Source commit / reference commit: base `ef2be5914652f6eb0f656f5ce123269c62cafd7d`. No reference source.
- Claim status:
  - Observation: the anchors, FDE extents, tables and records that
    [`verify.py`](verify.py) derives from the target bytes. It runs the deploy
    dispatcher `0x2c47660` from its entry until it returns, in
    `tools/x86_115.py`. The captured node is never executed.
  - Inference: the role names. `hip3_no_cross` (+0x42ae) comes from
    RE-010-node115-exchange-global-actions. The names of modes 1 and 2 are the
    order of the wire enum (`noCross`, `strictIsolated`); the two 0xf0 texts
    agree with it.
  - Open: see Limits.
- Tools: Python 3.12.3, objdump 2.42 (reading only), Rust 1.95.0.

## Answer

`setMarginModes` is raw tag 12 of the dispatcher. Its action image holds a map
from coin to mode byte at +8. The checks run in this order:

| # | check | code | result |
| --- | --- | --- | --- |
| 1 | more than 10,000 entries | `0x2c672c0`, `cmp rsi, 0x2711` at `0x2c672db` | 0x158 |
| 2 | per coin, in byte order: longer than 100 bytes | `0x2c66560`, `0x2c66575` | 0x158 |
| 3 | per coin: no DEX has the name before the first `:` | `0x446af70` | 0x156 |
| 4 | per coin: the DEX has no asset of this name | `0x421a8b0` | 0x68 |
| 5 | per coin: another DEX than the first coin; or no coin at all | `0x2c67410`, `0x2c674ea` | 0xf8 |
| 6 | the DEX is disabled (byte +0x468 is 1, 2 or 3) | `0x2c4835f` | 0x178 |
| 7 | Main, or the caller is neither the deployer nor a sub-deployer for action 16 | `cl = 0x10` at `0x2c47bc1`, `0x469e170` | 0xf4 |
| 8 | per entry: mode 0 while `hip3_no_cross` is set | `0x2c4e550`, `0x2c4e7fa..0x2c4e808` | 0xf0 `cross margin not supported` |
| 9 | per entry: another mode for an asset whose mode is 0 | `0x2c4e843..0x2c4e855` | 0xf0 `Cannot change normal margin mode to strict isolated or no cross margin mode` |

Checks 1 to 4 are repeated in the body (`0x24a4c50`, `0x2c4e550`) and cannot
fail there. When every entry passes, `0x2c42360` writes the mode bytes at +0x1c
of the 32-byte asset records. Nothing else changes, and one refused entry
leaves all modes as they were.

Consequences that the records show:

- Normal margin cannot be left, but modes 1 and 2 can be exchanged in both
  directions, and either can become normal while `hip3_no_cross` is clear.
- Setting normal on a normal asset passes, except while `hip3_no_cross` is set.
- An unknown coin (0x68) and a mixed list (0xf8) are reported before the
  permission; a refused mode only after it.

## Evidence

- Change types: non-ui
- [`oracle.tsv`](oracle.tsv): 57 records, 20 accepted (0xe) and 37 refused
  (0x68 5, 0x156 1, 0x158 2, 0x178 4, 0xf0 13, 0xf4 6, 0xf8 6). They hold
  every stored mode with every new mode and both values of the setting, mixed
  lists in both orders, action maps as a wrapped ring and as a one-leaf B-tree,
  up to 64 entries, and assets stored in reverse order. Every record compares
  all bytes of the image before and after.
- [`offline.log`](offline.log): the complete output of `verify.py`, the
  mutation run, and the tests.
- Code controls: 9 single-byte patches, each changes records.
- Rust controls: [`mutate.py`](mutate.py) changes one rule in a copy of the
  crate; 15 of 15 fail the replay.

Real code in the interpreter: 23 bodies, listed by `verify.py` with their
digests. Modelled: the allocator, `memcmp`, `memcpy`, `memmove` and the panic
slots of RE-010-node115-sub-deployer-table-insert. The apply step `0x2c42360`
was already matched by RE-007-node115-dex-registry-asset-flags, which left the
meaning of the byte open. This packet answers that: it is the margin mode.

## Reconstruction

`DexRegistry::set_margin_modes` (`src/dex-registry/src/registry.rs`) holds
checks 1 to 9 and the write.
`src/dex-registry/tests/set_margin_modes_emulated.rs` replays the 57 records
and compares the metadata, records and modes of every row.

`src/hl-node/src/perp_deploy.rs` now decodes `setMarginModes`. Before, a block
with this action was refused. The selection `0x2947ff0` runs the same group
step first (`0x5fe5ac[12]` = `0x294831a`, call at `0x294832a`), as it does for
`setOpenInterestCaps`. The node test
`signed_margin_modes_apply_as_a_whole_and_survive_restart` sends signed blocks,
checks eleven refusals with unchanged rows, and reloads the checkpoint from
disk twice. The checkpoint reader refused a stored normal asset while the
setting is on. It now accepts it, because the target can switch the setting on
after such an asset exists (global action AA) and `0x2c47660` runs on that
state. `RE-007-i3920-node-deployment` pins changed `src/hl-node` files;
its hashes follow them.

## Reproduce

From the repository root, with the target in place:

```sh
p=research/work-items/RE-007-i3920-set-margin-modes
python3 -B $p/verify.py
python3 -B $p/mutate.py
cargo +1.95.0 test --locked --offline --manifest-path src/dex-registry/Cargo.toml
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --lib
(cd $p && sha256sum -c MANIFEST.sha256)
```

## Limits

- The two other copies of the dispatcher (`0x55aca20`, `0x55b2720`) were not run.
- Above 64 entries the converted map becomes a B-tree (`0x23b2820`). That path
  was not run. The bound of 10,000 entries was read, not run.
- The wire order of duplicate coins is not established. The node refuses a
  block with a duplicate, as for `setOpenInterestCaps`.
- No action of `src/hl-node` changes its `hip3_no_cross` input yet.
- The local node has no trading on HIP-3 markets, so the new mode has no
  effect on margin there.
- No window is registered, and no progress gate is requested.

Next: `setMarginTableIds` (raw 6, body `0x2c4966e`, step `0x2c440c0`), which
writes the table key of the same records.

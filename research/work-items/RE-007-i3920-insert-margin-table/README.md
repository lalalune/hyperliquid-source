# RE-007 · #3920 · Which margin tables a deployer can add to a HIP-3 DEX

What does node #115 check when a deployer sends `insertMarginTable`, in which
order, and what does it write?

- Component ID: `dex-registry` (issue #3920), with `clearinghouse`, used by
  `src/hl-node`.
- Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
  All addresses are ELF VAs.
- Source commit / reference commit: base `b2feeec38f367a7ae72ee7ee3c2385d270a92755`. No reference source.
- Claim status:
  - Observation: the anchors, tables, records and bodies that
    [`verify.py`](verify.py) derives from the target bytes. It runs the deploy
    dispatcher `0x2c47660` from its entry until it returns, in
    `tools/x86_115.py`. The captured node is never executed.
  - Inference: the role names.
  - Open: see Limits.
- Tools: Python 3.12.3, objdump 2.42 (reading only), Rust 1.95.0.

[RE-007-node115-margin-table-registration](../RE-007-node115-margin-table-registration/README.md)
ran the table checks `0x469be20` and the insert `0x3c42880` as single functions.
This packet runs the whole action around them, with name and permission, reads
the stored tables back with the target's resolver, and applies the action in the
node.

## Answer

`insertMarginTable` is raw tag 4. Its action image holds the DEX name at +8, the
description at +0x20 and the tiers at +0x38, 16 bytes each. The checks run in
this order:

| # | check | code | result |
| --- | --- | --- | --- |
| 1 | DEX name longer than 100 bytes | `0x2c4799d` | 0x158 |
| 2 | no such DEX | `0x446af70` | 0x156 |
| 3 | the DEX is disabled | `0x2c47660` | 0x178 |
| 4 | Main, or the caller is neither the deployer nor a sub-deployer for action 10 | `0x469e170` | 0xf4 |
| 5 | description longer than 250 bytes | `0x469be47` | 0x16c |
| 6 | more than three tiers | `0x469beaa` | 0x158 |
| 7 | no tier; a bound of 922,337,203,685,477,580 or more; a first bound other than 0; a leverage above 50; a bound above 10^15; a leverage that does not fall; a bound that does not rise | `0x469be20` | 0x16b with a text; 0x154; 0x16b; 0x42; 0x16b; 0x16b; 0x16b |
| 8 | the DEX has 100 tables already | `0x3c42880` | 0x17b |
| 9 | the next ID would not be above 50 | `0x3c42a91` | 0x16d |

The order within row 7 is in the registration packet; the records agree with it.

**The new table gets the ID after the largest one of the DEX. The action does
not name it and no result reports it.** A new DEX has table 50, so the first one
is 51. The table also takes over the word +0x58 of the row, its collateral
index. Two equal tables get two IDs.

## Evidence

- Change types: non-ui
- [`oracle.tsv`](oracle.tsv): 93 records with 112 actions: 50 accepted
  (0xe), the others refused with 0x42 (8), 0x154 (5), 0x156 (2), 0x158 (4),
  0x16b (21), 0x16c (3), 0x16d (9), 0x178 (3), 0x17b (3) and 0xf4 (4). A record
  has the new tables as the target's resolver `0x3c43150` returns them, with
  deductions. All bytes of the image outside the table stores are compared before
  and after, and all bytes after a refusal.
- They cover each tier bound at its edge, stores of 31 to 100 tables with the
  change from ring to B-tree at 65, a last ID of 4,294,967,295, and stores
  without table 50.
- The two other dispatcher copies, `0x55aca20` and `0x55b2720`, give the same
  93 records.
- [`bodies.tsv`](bodies.tsv): start, end, digest and number of executed
  instructions of the 41 bodies that ran.
- [`offline.log`](offline.log): the complete output of `verify.py`, the
  mutation run, and the tests.
- Code controls: 6 single-byte patches, each changes records.
- Rust controls: [`mutate.py`](mutate.py) changes one rule at a time in copies of
  the crates; 15 of 15 fail the replay.

Modelled: the allocator, `memcmp`, `memcpy`, `memmove`, `memset` and the panic
slots. An insert ends with the test of a std `Once` at `0x64f01d8`, whose value
it does not use; that is taken as done.

## Reconstruction

`DexRegistry::insert_margin_table`
(`src/dex-registry/src/registry/margin_table_ids.rs`) holds checks 1 to 4.
Checks 5 to 9 and the insert were already in
`src/clearinghouse/src/margin_table_registration.rs`.
`src/hl-node/src/perp_deploy/margin_tables.rs` joins them.
`src/hl-node/tests/insert_margin_table_115.rs` replays the 93 records.

`src/hl-node/src/perp_deploy.rs` now decodes `insertMarginTable`. Before, a
block with this action was refused, and an asset could only name the tables 1 to
50. The node test
`signed_margin_tables_can_be_used_by_the_assets_and_survive_restart` sends signed
blocks, checks 12 refusals with unchanged rows, gives the new table to an asset
and to a new asset, fills the store to 100 tables, and reloads the checkpoint
from disk.

**Checkpoints.** The rows of the created DEXes now hold their tables. An older
`hl-node` wrote these rows without them, and before that without funding values,
under the same first byte. Such a checkpoint is refused with the text `written by
an older hl-node`, not read as something else. One without created DEXes has the
same bytes as before and opens
(`a_checkpoint_with_dexes_of_the_older_form_is_refused_by_name`).

## Reproduce

From the repository root, with the target in place:

```sh
p=research/work-items/RE-007-i3920-insert-margin-table
python3 -B $p/verify.py
python3 -B $p/mutate.py
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test insert_margin_table_115
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --lib
(cd $p && sha256sum -c MANIFEST.sha256)
```

## Limits

- `/info` still answers `marginTable` and `meta` for a created DEX with a local
  error, as before. The new tables are not in any reply.
- A leverage of 0 on the wire does not decode in #115 (the field is nonzero;
  RE-007-node115-margin-table-registration). The node refuses such a block. What
  #115 does with an action that does not decode is not shown here.
- The checkpoint is the one of the local ledger, not the state file of #115.
- No window is registered, and no progress gate is requested.

Next: raw 2 (`setOracle`), which gives these markets their prices.

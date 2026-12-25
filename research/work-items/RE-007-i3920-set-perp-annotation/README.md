# RE-007 · #3920 · A signed setPerpAnnotation and its /info replies in the node

What does the local node do with `setPerpAnnotation`, whose checks an earlier
packet already compared with #115?

- Component ID: `dex-registry` (issue #3920), with `exchange`, used by
  `src/hl-node`.
- Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
  All addresses are ELF VAs.
- Source commit / reference commit: base `b2feeec38f367a7ae72ee7ee3c2385d270a92755`. No reference source.
- Claim status: no new observation of the target. The action rules come from
  [RE-010-node115-exchange-annotation](../RE-010-node115-exchange-annotation/README.md),
  which runs the dispatcher `0x2c47660` from its entry on 405 cases. The replies
  come from
  [RE-015-i3921-perp-annotation-115](../RE-015-i3921-perp-annotation-115/README.md)
  and [RE-012-i11361-deployed-dex-replies](../RE-012-i11361-deployed-dex-replies/README.md).
- Tools: Python 3.12.3, Capstone 5, Rust 1.95.0.

## Answer

`setPerpAnnotation` is raw tag 15. Its checks, in this order:

| # | check | code | result |
| --- | --- | --- | --- |
| 1 | coin longer than 100 bytes; no such DEX; no such asset | `0x2c66560` | 0x158; 0x156; 0x68 |
| 2 | the DEX is disabled | `0x2c47660` | 0x178 |
| 3 | Main, or the caller is neither the deployer nor a sub-deployer for action 20 | `0x2c4831d` | 0xf4 |
| 4 | category over 15 bytes, description over 400, display name over 9, more than two keywords, a keyword over 10 | `0x3be2390` | 0x158 |
| 5 | the asset has an annotation less than 86,400 seconds old | `0x3be11d0` | 0xf0 |

The node applies this now. Before, a block with this action was refused.

- `Annotation::new` and `annotation::replace` in `src/exchange/src/annotation.rs`
  hold checks 4 and 5. They were taken out of `Exchange::set_perp_annotation`,
  which now calls them, so that the node uses the same code. The 1,215 comparisons
  of the RE-010 packet still pass (`offline.log`).
- `src/hl-node/src/perp_deploy.rs` decodes the action and keeps the annotations per
  DEX. The checkpoint holds them with their times, and rejects one that check 4
  would refuse or that names an asset the DEX does not have.
- `/info` answers `perpAnnotation`, `perpCategories` and `perpConciseAnnotations`
  from these annotations. Before, the replies were fixed at `null` and `[]`, which
  was right only while no action could write.

**Also corrected: `perpDexs` left out the funding values.** Since the node
applies `setFundingMultipliers`, `setFundingInterestRates` and
`setFundingClamps`, its reply still had empty lists for them. It now has the values
by coin. The tenth case of the #115 vectors in RE-012-i11361-deployed-dex-replies,
the one with funding maps, was skipped by the test and is now compared too.

## Evidence

- Change types: non-ui
- [`offline.log`](offline.log): `verify.py` of the RE-010 packet with the changed
  source, and the node tests.
- `signed_annotations_are_answered_by_info_and_survive_restart` sends signed
  blocks, checks eight refusals with unchanged rows, accepts each length at its
  limit, reloads the checkpoint from disk, tests the day at 86,399,999 and
  86,400,000 ms, and compares the text of the four replies.
- `rows_are_written_as_node115_writes_them` compares all ten #115 cases.

## Reproduce

From the repository root, with the target in place:

```sh
python3 -B research/work-items/RE-010-node115-exchange-annotation/verify.py
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --lib
(cd research/work-items/RE-007-i3920-set-perp-annotation && sha256sum -c MANIFEST.sha256)
```

## Limits

- The two other dispatcher copies, `0x55aca20` and `0x55b2720`, were not run with
  this action.
- The order of the rows in `perpCategories` and `perpConciseAnnotations` is the
  byte order of the coins, from RE-015-node115-perp-category-projection. The two
  lists were not run from #115 with rows of a created DEX here.
- No window is registered, and no progress gate is requested.

Next: raw 15 in the two other copies.

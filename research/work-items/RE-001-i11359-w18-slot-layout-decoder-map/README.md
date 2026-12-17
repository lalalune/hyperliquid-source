# RE-001 / #11359 / #3929: 59-slot field, child-layout and decoder join

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component: ABCI / storage. Worker 18. New packet only; no gate changes.

The missing deliverable was a single checked join between all 59 field identities,
native descriptors, child counts, scoped checkpoint projections and Rust code.
`measurements.json` supplies all rows, original descriptor bytes, relocated visit
and create addresses, compact offsets, checkpoint call bytes and source hashes.
`provenance.json` records the checkout and fetched main revisions, tool versions,
and comparison of every joined input with that main revision.

The join establishes 59/59 field identities and descriptors, 46/59 constructor
child counts and 9/59 generic Rust shape matches. The selected named projection
packets cover 40 slots (some only partially); Locus has additional partial packets.
The compact Rust projection dispatches exactly 13 slots. Those are separate
measures, not a reconstruction percentage. A descriptor allocation count does not
establish all descendants, leaf encodings or named checkpoint decoding.

The Rust named checkpoint module is an **encoder** that delegates child values;
its `state/read.rs` companion forwards an opaque owned state. Neither supplies
the missing per-field named decoder mapping. Every row therefore explicitly records
`rust_named_decoder: null` and “not established by this join.” This is not a claim
that no relevant decoder fragment exists elsewhere. Generic Rust root shape models
and Python named projections are not silently credited as Rust decoders.

## Reproduce and checks

From the repository root, with the authenticated artifact and Python 3:

```sh
python3 -B research/work-items/RE-001-i11359-w18-slot-layout-decoder-map/replay.py
(cd research/work-items/RE-001-i11359-w18-slot-layout-decoder-map && sha256sum -c MANIFEST.sha256)
```

`--write` regenerates the measured join after deliberate review. Default replay is
read-only (use `-B` to avoid Python caches). No target execution, target runtime
fixtures, compilation, signing, network access or normalization masks are used.

Replay runs the existing checkpoint-to-root verifier: 606 original instruction
pins, both named writer paths, all compact pointers and descriptors, and the
constant empty `aux` trailer. It then reads the target's relocated descriptors,
checks matched constructor and shape FDE body SHA-256 values, compares the Rust
encoder's 58 Exchange keys and the compact reducer's actual ordered return list,
and compares the entire result with the committed measurements. Five additional
controls reject a missing tail slot, reordered slots, a shifted Bridge input,
an invented Locus `aux` child and an unsupported Rust projection claim.

All addresses are ELF virtual addresses. Descriptor bytes are original on-disk
bytes; relocation targets are recorded separately. Constructor bounds and shape
bounds come from the named packets, with their complete body hashes rechecked.
This adds no new function-boundary claim. Named projection scope is inherited
from each linked packet, whose README and comparator files are hash-pinned.
Their full synthetic comparator suites are not rerun here. A source hash and
function name establish a mapping, not semantic correctness of that source.

## Complete slot table

“Count” is the constructor's allocated immediate child count (`—` means no join
to that constructor packet, not zero). “Scoped” means the linked named projection
claims the whole subtree within its documented input subset. “Partial” preserves
its exclusions. “Unmapped” means no named projection in this selected set.
Rust `compact` denotes `src/node115-abci/src/abci_hash/compact_exchange.rs::compact_exchange_rows`;
`vtg` denotes `src/node115-abci/src/abci_hash/vtg_tracker.rs::reduce_vtg_tracker`.
Both are root builders, not named decoders. Exact shape-model Rust references
appear in the machine-readable rows. The named Rust decoder column is unresolved
for every row.

| Slot | Field | Count | Named layout packet and scope | Rust root / decoder |
|---:|---|---:|---|---|
| 0 | `locus` | 16 | Partial Locus group (see below) | — / unresolved |
| 1 | `perp_dexs` | 2 | Unmapped in selected set | — / unresolved |
| 2 | `spot_books` | 2 | Unmapped in selected set | — / unresolved |
| 3 | `agent_tracker` | 5 | Unmapped in selected set | — / unresolved |
| 4 | `funding_distribute_guard` | 2 | [exchange-bucket-guards](../RE-009-node115-rmp-exchange-bucket-guards/README.md): Scoped | — / unresolved |
| 5 | `funding_update_guard` | 2 | [exchange-bucket-guards](../RE-009-node115-rmp-exchange-bucket-guards/README.md): Scoped | — / unresolved |
| 6 | `sub_account_tracker` | 2 | Unmapped in selected set | — / unresolved |
| 7 | `allowed_liquidators` | 2 | [exchange-address-sets](../RE-009-node115-rmp-exchange-address-sets/README.md): Scoped | — / unresolved |
| 8 | `bridge2` | 15 | Unmapped in selected set | — / unresolved |
| 9 | `staking` | 6 | Unmapped in selected set | — / unresolved |
| 10 | `c_staking` | — | Unmapped in selected set | — / unresolved |
| 11 | `funding_err_dur_guard` | 3 | [funding-error-guard](../RE-009-node115-rmp-funding-error-guard/README.md): Scoped | — / unresolved |
| 12 | `max_order_distance_from_anchor` | — | [exchange-limit-leaves](../RE-009-node115-rmp-exchange-limit-leaves/README.md): Scoped | compact / unresolved |
| 13 | `scheduled_freeze_height` | 2 | [exchange-limit-leaves](../RE-009-node115-rmp-exchange-limit-leaves/README.md): Scoped | compact / unresolved |
| 14 | `cancel_aggressive_orders_at_open_interest_cap_guard` | 2 | [exchange-bucket-guards](../RE-009-node115-rmp-exchange-bucket-guards/README.md): Scoped | — / unresolved |
| 15 | `last_hlp_cancel_time` | — | [exchange-times](../RE-009-node115-rmp-exchange-times/README.md): Scoped | compact / unresolved |
| 16 | `post_only_until_time` | — | [exchange-times](../RE-009-node115-rmp-exchange-times/README.md): Scoped | — / unresolved |
| 17 | `post_only_until_height` | — | [exchange-limit-leaves](../RE-009-node115-rmp-exchange-limit-leaves/README.md): Scoped | compact / unresolved |
| 18 | `spot_twap_tracker` | 3 | Unmapped in selected set | — / unresolved |
| 19 | `user_to_display_name` | 3 | [display-name-root](../RE-009-node115-rmp-display-name-root/README.md): Scoped | — / unresolved |
| 20 | `book_empty_user_states_pruning_guard` | 2 | [exchange-bucket-guards](../RE-009-node115-rmp-exchange-bucket-guards/README.md): Scoped | — / unresolved |
| 21 | `user_to_scheduled_cancel` | 3 | [scheduled-cancel-root](../RE-009-node115-rmp-scheduled-cancel-root/README.md): Scoped | — / unresolved |
| 22 | `hyperliquidity` | 2 | [hyperliquidity-root-projection](../RE-009-node115-rmp-hyperliquidity-root-projection/README.md): Partial | — / unresolved |
| 23 | `spot_disabled` | — | [exchange-direct-leaves](../RE-009-node115-rmp-exchange-direct-leaves/README.md): Scoped | compact / unresolved |
| 24 | `prune_agent_idx` | — | [exchange-direct-leaves](../RE-009-node115-rmp-exchange-direct-leaves/README.md): Scoped | compact / unresolved |
| 25 | `max_hlp_withdraw_fraction_per_day` | — | [exchange-limit-leaves](../RE-009-node115-rmp-exchange-limit-leaves/README.md): Scoped | compact / unresolved |
| 26 | `hlp_start_of_day_account_value` | 2 | [exchange-quantity-subtrees](../RE-009-node115-rmp-exchange-quantity-subtrees/README.md): Scoped | compact / unresolved |
| 27 | `pvs` | 2 | [exchange-quantity-subtrees](../RE-009-node115-rmp-exchange-quantity-subtrees/README.md): Scoped | compact / unresolved |
| 28 | `register_token_gas_auction` | 2 | [auction-full-subtrees](../RE-009-node115-rmp-auction-full-subtrees/README.md): Scoped | — / unresolved |
| 29 | `perp_deploy_gas_auction` | 2 | [auction-full-subtrees](../RE-009-node115-rmp-auction-full-subtrees/README.md): Scoped | — / unresolved |
| 30 | `spot_pair_deploy_gas_auction` | 2 | [auction-full-subtrees](../RE-009-node115-rmp-auction-full-subtrees/README.md): Scoped | — / unresolved |
| 31 | `hyper_evm` | 15 | Unmapped in selected set | — / unresolved |
| 32 | `vtg` | 3 | [vtg-empty-root](../RE-009-node115-rmp-vtg-empty-root/README.md): Partial | vtg / unresolved |
| 33 | `begin_block_logic_guard` | 2 | [exchange-bucket-guards](../RE-009-node115-rmp-exchange-bucket-guards/README.md): Scoped | — / unresolved |
| 34 | `user_to_evm_state` | 3 | [user-evm-state-root](../RE-009-node115-rmp-user-evm-state-root/README.md): Scoped | — / unresolved |
| 35 | `multi_sig_tracker` | 1 | Unmapped in selected set | — / unresolved |
| 36 | `reserve_accumulators` | 3 | Unmapped in selected set | — / unresolved |
| 37 | `partial_liquidation_cooldown` | 2 | [risk-settings-root](../RE-009-node115-rmp-risk-settings-root/README.md): Scoped | — / unresolved |
| 38 | `evm_enabled` | — | [exchange-direct-leaves](../RE-009-node115-rmp-exchange-direct-leaves/README.md): Scoped | compact / unresolved |
| 39 | `validator_l1_vote_tracker` | 4 | Unmapped in selected set | — / unresolved |
| 40 | `staking_link_tracker` | 1 | [staking-link-root](../RE-009-node115-rmp-staking-link-root/README.md): Scoped | — / unresolved |
| 41 | `action_delayer` | 6 | Unmapped in selected set | — / unresolved |
| 42 | `default_hip3_limits` | 6 | [risk-settings-root](../RE-009-node115-rmp-risk-settings-root/README.md): Scoped | — / unresolved |
| 43 | `hip3_stale_mark_px_guard` | 2 | [exchange-bucket-guards](../RE-009-node115-rmp-exchange-bucket-guards/README.md): Scoped | — / unresolved |
| 44 | `disabled_precompiles` | 2 | [exchange-address-sets](../RE-009-node115-rmp-exchange-address-sets/README.md): Scoped | — / unresolved |
| 45 | `lvt` | — | [exchange-times](../RE-009-node115-rmp-exchange-times/README.md): Scoped | — / unresolved |
| 46 | `hip3_no_cross` | — | [exchange-direct-leaves](../RE-009-node115-rmp-exchange-direct-leaves/README.md): Scoped | compact / unresolved |
| 47 | `initial_usdc_evm_system_balance` | 2 | [exchange-quantity-subtrees](../RE-009-node115-rmp-exchange-quantity-subtrees/README.md): Scoped | — / unresolved |
| 48 | `validator_l1_stream_tracker` | 1 | Unmapped in selected set | — / unresolved |
| 49 | `user_to_evm_to_l1_wei_remaining` | 3 | [evm-remaining-root](../RE-009-node115-rmp-evm-remaining-root/README.md): Scoped | — / unresolved |
| 50 | `dex_abstraction_enabled` | — | [exchange-direct-leaves](../RE-009-node115-rmp-exchange-direct-leaves/README.md): Scoped | compact / unresolved |
| 51 | `hil` | 4 | [hil-root](../RE-009-node115-rmp-hil-root/README.md): Scoped | — / unresolved |
| 52 | `oh` | 2 | [oh-time-stream](../RE-009-node115-rmp-oh-time-stream/README.md): Partial | — / unresolved |
| 53 | `pt` | 5 | Unmapped in selected set | — / unresolved |
| 54 | `pmi` | 2 | [pmi-slot-compare](../RE-009-node115-rmp-pmi-slot-compare/README.md): Scoped | — / unresolved |
| 55 | `pmn` | — | [exchange-direct-leaves](../RE-009-node115-rmp-exchange-direct-leaves/README.md): Scoped | compact / unresolved |
| 56 | `lhvt` | 6 | Unmapped in selected set | — / unresolved |
| 57 | `advt` | 6 | Unmapped in selected set | — / unresolved |
| 58 | `msc` | 12 | Unmapped in selected set | — / unresolved |

Slot 0 groups these sixteen inputs in order: `ctx`, `cls`, `scl`, `ftr`, `ust`, `chn`, `pdl`, `uaR`, `blp`, `qus`, `ctr`, `uac`, `vlt`, `hcm`, `pmu`, `msc`. The on-wire seventeenth `aux` key is not a root input.

Partial Locus references:

- [RE-009-node115-rmp-locus-ctr-ac-root](../RE-009-node115-rmp-locus-ctr-ac-root/README.md)
- [RE-009-node115-rmp-locus-ctr-root](../RE-009-node115-rmp-locus-ctr-root/README.md)
- [RE-009-node115-rmp-locus-misc-root](../RE-009-node115-rmp-locus-misc-root/README.md)
- [RE-009-node115-rmp-locus-qus-root](../RE-009-node115-rmp-locus-qus-root/README.md)
- [RE-009-node115-rmp-locus-scalars-root](../RE-009-node115-rmp-locus-scalars-root/README.md)
- [RE-009-node115-rmp-locus-uac-root](../RE-009-node115-rmp-locus-uac-root/README.md)
- [RE-009-node115-rmp-locus-uac-fresh-count](../RE-009-node115-rmp-locus-uac-fresh-count/README.md)
- [RE-009-node115-rmp-locus-uar-root](../RE-009-node115-rmp-locus-uar-root/README.md)

## Results and remaining work

See `checks.log` for actual replay output. Baseline `make doctor` and `make verify`
passed; verbose outputs are retained under `work/w18/` and their digests are in
`provenance.json`. `make reproduce` and the final main comparison are recorded
in `validation.log`. Full-suite/catalogue validation remains coordinator-owned.

This closes the bounded table/join deliverable, not #11359 or #3929. No new child
codec is claimed. Real checkpoint/root parity, all-slot Rust named decoding,
nonempty descendant closure for partial projections, block execution and trusted
root comparison remain open. Next: select an unmapped field using its recorded
visit/create addresses, prove its descendants and input grammar, then connect a
Rust decoder without treating a constructor count as the entire layout.

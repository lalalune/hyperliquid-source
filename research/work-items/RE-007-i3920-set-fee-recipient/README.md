# RE-007 · #3920 · Who can become the fee recipient of a HIP-3 DEX

What does node #115 check when a deployer sends `setFeeRecipient`, in which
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
  - Inference: the role names. The names `vlt` (+0xa18), `ust` (+0x968) and
    `fee_recipient` (schema +0x99) come from earlier packets cited below.
  - Open: see Limits.
- Tools: Python 3.12.3, objdump 2.42 (reading only), Rust 1.95.0.

## Answer

`setFeeRecipient` is raw tag 5 of the dispatcher. The action image holds the
recipient at +1 and the DEX name at +0x18. The checks run in this order:

| # | check | code | result |
| --- | --- | --- | --- |
| 1 | DEX name longer than 100 bytes | arm `0x2c4798f`, `cmp rcx, 0x64` at `0x2c4799d` | 0x158 |
| 2 | no row has the name | `0x446af70` called at `0x2c47a0d` | 0x156 |
| 3 | the row is disabled (byte +0x468 is 1, 2 or 3) | `0x2c4835f` | 0x178 |
| 4 | Main, or the caller is neither the deployer nor a sub-deployer for action 11 (`setFeeRecipient`) | selector 11 from `0x2c48345`, `0x469e170` | 0xf4 |
| 5 | the recipient has no user state in any DEX, Main included, and none in the spot clearinghouse | row loop `0x2c4941f..0x2c494f3`, `0x3bfcf60` called at `0x2c49b17` | 0x179 |
| 6 | the recipient is a vault address (map +0xa18) | `0x2d9a810` called at `0x2c49b59` | 0x179 |
| 7 | the recipient is not the zero address and its account class (+0x3c of the record from `0x2a8a770`) is 4 without flag +0x7b8, or another class above 1 without flag +0x7b9 | `0x2c4a6f5..0x2c4af9e` | 0x180 |
| 8 | name bound and row lookup again | `0x2c4afa9`, `0x2c4aff1` | never reached: checks 1 and 2 come first |

Success is result byte 0xe. It writes tag 1 at schema +0x99 and the address at
+0x9a (`0x2c4b042..0x2c4b061`) and changes no other byte of the exchange image.
The Display text of 0x179 is `Invalid perp DEX fee recipient` (`0x7de047`, arm
`0x46f127d`).

Consequences that the records show:

- The state of check 5 can be in another DEX than the one named, and a spot
  state alone is enough. A new address is refused even if the deployer sends it.
- The zero address is a valid recipient once it has a state. Its class is not
  read. No action value clears the override.
- The class bound is 2, as for the deployer of a new DEX. The adapter's gate on
  the caller uses the bound 3 (RE-010-node115-set-sub-deployers-adapter).
- A vault with a refused class gets 0x179, not 0x180. A stranger gets 0xf4 for
  any recipient.

The distribution of fees reads the override in preference to the deployer:
RE-010-node115-netting-settlement (`+0x99 selects +0x9a over +0x70`).

## Evidence

- Change types: non-ui
- [`oracle.tsv`](oracle.tsv): 84 records, 42 accepted (0xe) and 42 refused
  (0x156 2, 0x158 2, 0x178 4, 0x179 18, 0x180 11, 0xf4 5). They cover user
  tables with none, one and up to four entries, vaults in a wrapped ring and in
  a one- and two-level B-tree, seven classes with each flag pair, both owners
  of permission, one to three HIP-3 rows and the replacement of an earlier
  override. Every record compares all bytes of the image before and after.
- [`offline.log`](offline.log): the complete output of `verify.py`, the
  mutation run, and the tests.
- Code controls: 13 single-byte patches of the dispatcher, each changes records.
- Rust controls: [`mutate.py`](mutate.py) changes one rule or the order of two
  checks in a copy of the crate; 14 of 14 fail the replay.

Real code in the interpreter: the dispatcher, both row lookups, the membership
search, both address hashers and their table searches, the vault map search and
the account lookup (17 bodies; no other code runs). Modelled: the allocator,
`memcmp`, `memcpy` and the panic slots of
RE-010-node115-sub-deployer-table-insert, and the Once word of the fallback
account record `0x64fd9b0` as completed, as in
RE-007-i3920-register-asset-adapter.

## Reconstruction

`DexRegistry::set_fee_recipient` (`src/dex-registry/src/registry.rs`) holds
checks 1 to 7 and the write.
`src/dex-registry/tests/set_fee_recipient_emulated.rs` replays the 84 records
and compares the encoded metadata of every row. `RegistryError` gets the
variant `InvalidFeeRecipient` (0x179).

`src/hl-node/src/perp_deploy.rs` now decodes `setFeeRecipient`. Before, a block
with this action was refused. The selection `0x2947ff0` treats it like
`disableDex`: arm `0x2948163` (`0x5fe5ac[5]`) reads the name at +0x18, applies
the bound 100 and joins the same row lookup. User states and vaults are read
as the earlier actions of the block left them. The node test
`signed_fee_recipient_is_checked_and_survives_restart` sends signed blocks,
checks each refusal and the unchanged rows, reloads the checkpoint from disk
twice, and lets a sub-deployer change the recipient after the first reload.
`RE-007-i3920-node-deployment` pins changed `src/hl-node` files; its
hashes follow them.

## Reproduce

From the repository root, with the target in place:

```sh
p=research/work-items/RE-007-i3920-set-fee-recipient
python3 -B $p/verify.py
python3 -B $p/mutate.py
cargo +1.95.0 test --locked --offline --manifest-path src/dex-registry/Cargo.toml
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --lib
(cd $p && sha256sum -c MANIFEST.sha256)
```

## Limits

- The two other copies of the dispatcher (`0x55aca20`, `0x55b2720`) were not run.
- The initializer of the static account record was not run. Its class byte is 0
  in the file, and the records use that value for an address without a record.
- The local node has no users in its HIP-3 markets, so check 5 reads the Main
  and spot states there. The registry function takes the combined answer.
- The local node does not charge trading fees on HIP-3 markets, so nothing is
  paid to the recipient yet.
- No window is registered, and no progress gate is requested.

Next: the other refused operations. RE-007-i3920-set-margin-modes continues with
raw 12.

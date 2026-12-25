# RE-007 · #3920 · Which margin table IDs a deployer can set on HIP-3 assets

What does node #115 check when a deployer sends `setMarginTableIds`, in which
order, and what does it write?

- Component ID: `dex-registry` (issue #3920), used by `src/hl-node`.
- Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
  All addresses are ELF VAs.
- Source commit / reference commit: base `05d097a53e245681c93c16fc91c28a632e293861`. No reference source.
- Claim status:
  - Observation: the anchors, FDE extents, tables and records that
    [`verify.py`](verify.py) derives from the target bytes. It runs the deploy
    dispatcher `0x2c47660` from its entry until it returns or panics, in
    `tools/x86_115.py`. The captured node is never executed.
  - Inference: the role names.
  - Open: see Limits.
- Tools: Python 3.12.3, objdump 2.42 (reading only), Rust 1.95.0.

Earlier packets read parts of this path: RE-007-node115-margin-search-users and
RE-007-node115-margin-table-id-apply ran single functions, and
RE-007-node115-margin-table-ids-action matched `0x2c440c0` byte for byte. This
packet runs the whole action, with permission and group step, and applies it in
the node.

## Answer

`setMarginTableIds` is raw tag 6 of the dispatcher. Its action image holds a
map from coin to a u32 ID at +8. The checks run in this order:

| # | check | code | result |
| --- | --- | --- | --- |
| 1 | more than 10,000 entries | `0x2c66a20`, again `0x24a47c0` | 0x158 |
| 2 | per coin, in byte order: longer than 100 bytes; no such DEX; no such asset; another DEX than the first coin. Also: no coin at all | `0x2c66a20`, `0x2c66560` | 0x158; 0x156; 0x68; 0xf8 |
| 3 | the DEX is disabled | `0x2c47660` | 0x178 |
| 4 | Main, or the caller is neither the deployer nor a sub-deployer for action 13 | `cl = 0x0d` at `0x2c47c59`, `0x469e170` | 0xf4 |
| 5 | per entry: ID of 50 or more that is not a custom table of this DEX | `0x2c44352`, `0x4556c50` | 0x16a |

Only then does `0x2c43ef0` hand each pair to the writer `0x4477d00`, which
stores the ID at +0x18 of the 32-byte asset record. One refused entry leaves
all IDs as they were.

**ID 0 makes the writer panic.** IDs below 50 are not looked up, so 0 passes check 5.
Built-in table 0 has no tiers. The writer stores the ID and then compares the
new with the old table (`0x38b5600`, call at `0x4477dae`). If exactly one of
them is empty, that is an `Option::unwrap` on `None` at
`l1/src/clearinghouse/margin_table.rs:145:105`. The records show it for 0 over
a built-in and over a custom table, for both kinds over 0, and for a second
entry. 0 over 0 passes. Not shown here: whether a signed action with ID 0
reaches the dispatcher, and what the node does with the panic.

The status 0x16a carries the ID of the entry before the refused one. For the
first entry it carries what the register `r13d` still holds, here the low half
of a heap address, so that number can differ between nodes. The records show
it as `-`.

## Evidence

- Change types: non-ui
- [`oracle.tsv`](oracle.tsv): 79 records: 28 accepted (0xe), 39 refused (0x68 3,
  0x156 1, 0x158 1, 0x16a 19, 0x178 4, 0xf4 6, 0xf8 5) and 12 that panic. They
  hold a built-in, a custom and the empty table, each with 14 new IDs, lists
  with the refused entry at each place, tables of another DEX, action maps as a
  ring and as a B-tree, and up to 70 entries. Every record compares all bytes
  of the image before and after.
- [`offline.log`](offline.log): the complete output of `verify.py`, the
  mutation run, and the tests.
- Code controls: 10 single-byte patches, each changes records.
- Rust controls: [`mutate.py`](mutate.py) changes one rule in a copy of the
  crate; 11 of 11 fail the replay.

Real code in the interpreter: the bodies that `verify.py` lists with their
digests, among them the initializer `0x38dfb50` of the built-in tables.
Modelled: the allocator, `memcmp`, `memcpy`, `memmove`, `memset` and the panic
slots.

## Reconstruction

`DexRegistry::set_margin_table_ids`
(`src/dex-registry/src/registry/margin_table_ids.rs`) holds the checks and the
write. The panic is the error `EmptyTable`, returned before any write.
`src/dex-registry/tests/set_margin_table_ids_emulated.rs` replays the 79
records.

`src/hl-node/src/perp_deploy.rs` now decodes `setMarginTableIds`. Before, a
block with this action was refused. A block that would make the target panic is
still refused, with the ledgers unchanged. The node test
`signed_margin_table_ids_apply_as_a_whole_and_survive_restart` sends signed
blocks, checks ten refusals with unchanged rows, reloads the checkpoint from
disk, and sends the block with ID 0.

## Reproduce

From the repository root, with the target in place:

```sh
p=research/work-items/RE-007-i3920-set-margin-table-ids
python3 -B $p/verify.py
python3 -B $p/mutate.py
cargo +1.95.0 test --locked --offline --manifest-path src/dex-registry/Cargo.toml
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --lib
(cd $p && sha256sum -c MANIFEST.sha256)
```

## Limits

- No DEX in the records has a user with state. After the store, `0x4477d00`
  walks those users and updates the ones that hold the asset (`0x4202c80`).
  That part was not run and is not modelled. The local node has no positions on
  HIP-3 markets.
- This packet runs `0x2c47660` only. RE-007-i3920-dispatcher-copies runs the same
  records in `0x55aca20` and `0x55b2720`.
- The bound of 10,000 entries was read, not run.
- That a custom table always has a tier comes from
  RE-007-node115-margin-table-registration (V3, 0x16b), not from this packet.
- The wire order of duplicate coins is not established. The node refuses a
  block with a duplicate, as for `setOpenInterestCaps`.
- No window is registered, and no progress gate is requested.

Next: the user walk of `0x4477d00` after the comparison.

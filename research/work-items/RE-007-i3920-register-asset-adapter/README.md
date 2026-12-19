# RE-007 #3920: how does the #115 deploy adapter turn a registerAsset / registerAsset2 value into the dispatcher's image, and does anything it adds change the outcome?

- Component ID: `dex-registry` (RegisterAsset action path, one frame above
  `RE-007-i3920-register-asset-dispatch`)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: origin/main (rebased before landing)
- Claim status:
  - Observation: every row of [adapter.tsv](adapter.tsv). The adapter
    `0x29467e0`, the lookup `0x2a8a770`, the String clone `0x141e750`, the
    dispatcher `0x2c47660`, the handler `0x2c46270` and their callees all run
    from the binary's bytes in `tools/x86_115.py`; the binary is never
    executed. Also observed: the instruction sites, strings, jump-table
    entries and FDE extents that `verify.py` checks.
  - Inference: the field names (`schema`, `assetRequest`, `dex`, `maxGas`)
    come from the serializer `0x28c25c0`, on the reading that the serializer
    and the adapter take the same value. Both index variants by byte 0, and
    the offsets the serializer passes (+8, +0x40, +0x78, +0x90) are the
    offsets the adapter copies. The "account mode" reading of record byte
    +0x3c follows `RE-010-node115-set-sub-deployers-adapter`.
  - Rust: new `dex_registry::registry::{RegisterAssetVariant,
    adapt_register_asset, DEPLOY_ACCOUNT_FALLBACK_RECORD_BYTE}`. The test
    `register_asset_adapter_emulated` replays the oracle.
- Scope included: the adapter from its entry to its `ret` on Hip3DeployAction
  variants 0 (`registerAsset`, arm `0x294685f`) and 1 (`registerAsset2`, arm
  `0x2946eb1`) of table `0x5fe548`, including:
  - the identity copy and lookup `0x2a8a770`, on its empty-map path (fallback
    record) and its one-element path;
  - the account gate `0x2946819..0x2946848`;
  - the clone of the value into the stack image, the tails
    `0x2947854..0x2947956` and `0x294795b..0x2947a5d`, and the join
    `0x294766f`;
  - the real dispatcher and handler on round 11's fixture (all 35 of its
    vectors).
  
  Also run: a Some schema payload (the PrepareNew route) with the dispatcher
  call hooked, to record how the adapter clones the schema.
- Excluded: the other 16 arms; the PrepareNew route through the dispatcher
  (the schema rows stop at the dispatcher's entry); the account map's hash
  path (more than one entry) and the Once initializer of the fallback record
  (its word +0x40 is served as 0, as in the set-sub-deployers packet); the
  admission checks of `0x2c1c680` and every frame above it; `0x2c1c680`'s
  drop of the value after the call (the harness drops the value's buffers
  itself).

## Question

Round 11 ran the dispatcher on a hand-built raw image. In #115 the image
comes from the adapter `0x29467e0`, which `0x2c1c680` (`0x2c1c9e1`) and the
MultiSig router `0x2bdbaa0` call with the signed action's
`Hip3DeployAction` value. What does the adapter do to a RegisterAsset value
before the dispatcher sees it? Is the outcome the same as round 11's?

## Answer

1. **Gate first.** The adapter runs the account gate of
   `RE-010-node115-set-sub-deployers-adapter` before it reads the value.
   Record byte 4 needs exchange +0x7b8. Any other byte passes below 3 or
   when +0x7b9 is set. A refusal is result `0xf` with status `0x185`, and the
   dispatcher is never called. A signer that is not in the account map
   (count 0 at +0x978) gets the static record `0x64fd9b0` (GOT `0x64e71a8`).
   That record's byte +0x3c is 0 in the file, so the signer passes. The gate
   behaves the same for both variants (18 gate rows, 6 refused).
2. **Image tag = variant.** Arm 0 writes the tag immediate 0
   (`0x294794d`) and arm 1 writes 1 (`0x2947a54`). Dispatcher table
   `0x60a7a8` sends raw 0 and raw 1 to the same arm, `0x2c4775d`. The two
   variants differ only in that tag. Round 11 showed what the tag changes:
   raw 0 doubles assetRequest byte +0x34 (`0x2c4882f`).
3. **The image is a clone.** Each String (assetRequest +0x40 and +0x58,
   dex +0x78, and the schema's String at +8 when the schema is Some) gets a
   fresh `malloc` of the length, or pointer 1 when the length is 0. Its
   capacity is set to the length; the value's capacity is never copied. The
   rows raise every value capacity by 0x10 to show this. The other bytes are
   copied: assetRequest +0x70..+0x75, maxGas +0x90..+0x9f, and for a Some
   schema +0x20..+0x3d. The bytes the adapter does not write from the value
   are the same in every row. On the None path (only word +8 = `1 << 63`;
   `xor eax,eax; cmp 8(%r12),%rax; jno` at `0x2947859` takes the None branch
   on signed overflow) they are +1..+7 (identity bytes left by the lookup
   copy at `0x2946807`), +0x10..+0x3f and +0x76..+0x77. A Some schema also
   leaves +0x3e..+0x3f unwritten.
4. **The outcome is round 11's.** For each of the 35 dispatch vectors, the
   adapter row equals round 11's `dispatch.tsv` row of the same image in
   every column. This covers result, handler arguments, reached checkpoints,
   transfer, ledger before and after, effect, record and
   `n_reserve_deployments_used`. It holds under two stack fills (0xa5 and
   0x5a) and with the value's unused bytes set to 0xee. So nothing the
   adapter leaves unwritten is read on the Existing route, and the adapter
   adds no check, refund or rollback around the dispatcher. That includes
   the 0x18f-after-commit rows: the record stays, and the adapter returns
   the out pointer (`0x2947682`).
5. **No leak.** The dispatcher frees or stores every buffer the adapter
   allocated (round 11's ownership check). The value's own buffers stay with
   the caller.

Related, from lane i3918 (PR #12789): no instruction of `0x2c71250` (FDE to
`0x2c71ea5`) copies or restores exchange state around the router call
`0x2bda7c0` at `0x2c719c3` or around `0x2c70fe0`. Its memcpys are
item-sized, and it converts an error result (tag `0xf`) through
`0x25f77a0`/`0x2df6730`. Its callees were not inspected there. Together with
round 11's decoded frames, no frame from the dispatcher up to `0x2c71250`
undoes a committed record in the code examined. Frames above `0x2c71250`
remain open.

## Reproduce

```sh
python3 -B research/work-items/RE-007-i3920-register-asset-adapter/verify.py --check --self-test
(cd src/dex-registry && CARGO_TARGET_DIR=../../work/target cargo test --offline --locked --test register_asset_adapter_emulated)
sh research/work-items/RE-007-i3920-register-asset-adapter/mutants.sh
```

`verify.py` imports round 11's `verify.py` (and through it rounds 6 to 10),
so their static checks and fixtures are reused unchanged. Each run:

- calls round 11's `dispatch_run`, which builds the image at the same address
  and checks the end state;
- runs the adapter with RSI the value instead of the dispatcher;
- at the dispatcher's entry, checks the image field by field against the
  value;
- at the handler's entry, runs round 11's argument check with the cloned
  pointers mapped back to the value's after a byte comparison;
- after the adapter's `ret`, drops the value's buffers before round 11's leak
  check.

## Evidence

- [adapter.tsv](adapter.tsv) has two parts.
  - The first part: 35 rows of dispatch vectors (column `fill` = `both`,
    `dispatch` = `same`) and 18 gate rows. The gate rows cross record bytes
    0, 2, 3, 4 and 0xff with +0x7b8/+0x7b9, on raw 0 and raw 1, plus a
    signer not in the map.
  - The second part: 4 schema rows (raw 0/1, empty/named schema String).
- Results: 25 `0xe`, 6 `0xf:0x185` (gate), 22 other `0xf` (round 11's
  dispatcher refusals and transfer failures); 38 rows reach the handler.
- Mutation controls (`--self-test`) are byte patches of the binary, and each
  must change its row:

  | patch | row | result |
  | --- | --- | --- |
  | tag immediate 0 -> 1 at `0x294794d` | `raw0-b1/one-row-300` | halt: image tag 1, value variant 0 |
  | `movzbl 0x74` -> `0x75` at `0x294692d` | `raw0-b1/one-row-300` | handler argument mismatch |
  | `cmp $3` -> `$5` at `0x294683c` | `gate-3-0-0` | 0x185 becomes 0xe |
  | +0x7b8 -> +0x7b9 at `0x2946821` | `gate-4-1-0` | 0xe becomes 0x185 |

  A corrupted oracle row is also detected.
- [mutants.sh](mutants.sh): 5 edits of the Rust model (gate bounds, fallback
  byte, variant map, flag doubling) each fail `register_asset_adapter_emulated`.
- [offline.log](offline.log): the commands above and their output.

## Unknowns

- What `0x2c1c680` does with the value after the adapter returns (decoded
  only in round 11).
- Whether `0x2c1c680`'s earlier checks (run for raw 11 in
  `RE-010-node115-deploy-route-checks`) treat raw 0/1 differently.
- The PrepareNew route through the dispatcher with an adapter-built image.
- Frames above `0x2c71250`.

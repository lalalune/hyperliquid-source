# RE-007 #3920: does anything above the #115 RegisterAsset handler undo a record committed before the fee transfer fails?

- Component ID: `dex-registry` (RegisterAsset action path; the ledger side is
  `clearinghouse::spot_clearinghouse` through `hl-node::register_asset_fee`)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: origin/main (rebased before landing)
- Claim status:
  - Observation: every row of [dispatch.tsv](dispatch.tsv) (the deploy
    dispatcher `0x2c47660`, the handler `0x2c46270` and all their callees
    run from the binary's bytes in `tools/x86_115.py`; the binary is never
    executed), and the instruction sites and FDE extents `verify.py` checks.
  - Observation (decoded, not run): the five frames between the dispatcher
    and the per-action loop of `0x2c71250` (table below).
  - Inference: that the per-action loop in `0x2c71250` is the block's action
    loop (its two call sites pass the exchange pointer and step through a
    vector of 0x48- / 0x128-byte action entries). Role names ("dispatcher",
    "adapter", "consumer") follow the earlier RE-010 packets.
  - Rust: new `dex_registry::registry::register_asset_record_flag`; the
    tests `register_asset_dispatch_emulated` (dex-registry) and
    `dispatcher_returns_the_transfer_failure_with_the_record_kept` (hl-node)
    replay the oracle.
- Scope included: the dispatcher `0x2c47660` (FDE to `0x2c4d2e9`) on raw tags
  0 and 1 with an Existing payload (`+8 == 1 << 63`): name bound
  `0x2c47764`, lookup `0x446af70` (GOT `0x64e6a68`), the Existing test
  `0x2c47af3`, the disabled / Main / owner / sub-deployer checks
  `0x2c4834f..0x2c48732` with selector 8 (sub-deployer lookup `0x469e170`),
  the marshalling into the handler's arguments (raw 0 `0x2c487aa`, raw 1
  `0x2c49135`), the handler with its real charge check and transfer
  (round 10's `joined.py` fixture, imported unchanged), the result copy and
  the action drop. Decoded only: `0x29467e0`, `0x2c1c680`, `0x2bda7c0`,
  `0x2c69220`, `0x2c70fe0`, `0x2c71250` on the error path.
- Excluded: the PrepareNew route through the dispatcher (round 6 ran its
  callees); the adapter `0x29467e0`'s RegisterAsset arm (how the signed
  action becomes the raw image) and the admission checks of `0x2c1c680`;
  gas-priced (non-reserve) requests (`0x3be5790`); whatever runs above
  `0x2c71250` (a block-level copy of the whole exchange, if any, is not
  examined); image byte `+0x74` values other than 0 and 1.

## Question

Round 10 found that RegisterAsset can commit the new asset record and then
return the transfer's `0x18f` (a context token at or past the token count with
price 0 passes the charge check but not the transfer's token bound). Does the
dispatcher, or a frame above it, roll the record back on that error? And how
does the dispatcher build the handler's arguments from the action?

## Reproduce

```sh
python3 -B research/work-items/RE-007-i3920-register-asset-dispatch/verify.py --check --self-test
(cd src/dex-registry && CARGO_TARGET_DIR=../../work/target cargo test --offline --locked --test register_asset_dispatch_emulated)
(cd src/hl-node && CARGO_TARGET_DIR=../../work/target cargo test --offline --locked --lib register_asset_fee)
sh research/work-items/RE-007-i3920-register-asset-dispatch/mutants.sh
```

`verify.py` imports `RE-007-i3920-register-asset-transfer/joined.py` (and
through it rounds 6 to 10), so their static checks run too. Per run it calls
the dispatcher with RDI the result, RSI the exchange block, RDX the signer's
20 bytes and RCX a 0xa0-byte raw image: `+0` tag, `+8` schema payload (0x38
bytes, word 0 `1 << 63`), `+0x40` asset argument (0x38 bytes), `+0x78` DEX
name String, `+0x90` / `+0x98` the two words. At the handler's first
instruction it records RSI, RDX, RCX, R8, R9 and the three stack structures
and requires: RSI the exchange, RDX the signer, RCX the row's deployer
(schema `+0x70`), R8/R9 the image words, stack `+8` the asset argument,
`+0x10` the name String, `+0x18` the payload. Per run it also requires that no
registry byte outside row 2 / state 2 and no exchange byte outside the two
ledger maps changes, that every allocation is freed or owned, and, for the 15
scenarios that are also in `joined.tsv`, that the dispatcher's end state
(reached checkpoints, transfer, ledger, fees, record count, record,
`n_reserve_deployments_used`) equals the handler-only run (`joined` = `same`).

## Evidence

35 dispatcher runs: 13 return result byte `0xe`, 22 `0xf`; 26 enter the
handler, 15 reach the transfer.

| finding | rows |
| --- | --- |
| Transfer failure after the commit: result `0xf`, status `0x18f` at `+0x10`, the record stays appended (n 3 -> 4), ledger and counter unchanged | raw1/token-past-count-p0, ...-4rows, raw0-b0/b1/token-past-count-p0, raw1/sub-deployer-p0-past-count |
| Every dispatcher end state equals the handler-only run of round 10 | the 15 `raw1/*` rows marked `same` |
| Raw 0 doubles image byte `+0x74` into the asset argument `+0x34` (`add cl, cl` at `0x2c4882f`); raw 1 copies the 0x38 bytes unchanged. The committed record's flag is that byte | raw0-b0/* (flag 0), raw0-b1/* (flag 2), raw1/* (flag 1) |
| A sub-deployer granted selector 8 registers; the handler gets the signer as caller and the deployer as owner; the signer pays from its own spot row (`S:0/1000 -> 0/700`, fee 300) | raw1/sub-deployer-pays, -broke (0x18f at the charge check, nothing committed) |
| Refusals before the handler, nothing changed and the image's buffers freed: `0xf4` stranger (raw 0 and 1), sub-deployer with selector 9 only, empty name (Main); `0x178` disabled state 1 or 2, also for a stranger (the disabled test comes first); `0x156` unknown name; `0x158` 101-byte name | 9 rows |

Error path above the dispatcher (decoded; `verify.py` checks the bytes of
each site):

| frame (FDE) | after the call on an error result |
| --- | --- |
| dispatcher `0x2c47660` | copies the handler's 0x70-byte result to out `+0x10`, writes `0xf` at out `+0` (`0x2c48911` raw 0, `0x2c492b5` raw 1), then jumps through `0x60adac[0]` / `0x60ad20[1]`, both the epilogue `0x2c4c3fe` (`ret`); no registry access |
| `0x29467e0` (to `0x2947ff0`) | `0x2947682`: `mov rax, r13`, epilogue, `ret` |
| `0x2c1c680` (to `0x2c1cbc9`) | `0x2c1c9e6`: `jmp` to the epilogue `0x2c1cb83` |
| `0x2bda7c0` (to `0x2bdb225`) | `0x2bdb167`: optional timing record (`0x5c842e0` / `0x5c84210`), copies the 0x80-byte result to its out, `ret` |
| `0x2c69220` (to `0x2c69793`) | `0x2c69579`: `jmp` to `0x2c696bc` (`ret`); its other call `0x2c69744` clears exchange `+0x78` and returns |
| `0x2c70fe0` (to `0x2c7124f`) | tests byte `0xf` (`0x2c7107b`), formats the message (`0x25f77a0`) and drops the copy (`0x2df6730`), bumps exchange `+8`, copies the 0xf0-byte action and the result into its out |
| `0x2c71250` (to `0x2c71ea5`) | both call sites (`0x2c7196a` through `0x2c70fe0`; `0x2c719c3` directly when exchange `+0x37db == 0`) store the result and continue with the next action on the same exchange pointer |

No frame from the handler up to the per-action loop copies or restores the
exchange or the registry: a record committed before a failed transfer stays
for the rest of the block.

## Implementation and comparison

- `register_asset_record_flag(raw_tag, image_byte)` in
  `src/dex-registry/src/registry.rs`: raw 0 doubles, raw 1 copies, other tags
  `None`.
- `tests/register_asset_dispatch_emulated.rs` (dex-registry) builds Main,
  `aaa` and `xyz` (deployer `0x5d..`, the row's disabled state and sub-deployer
  grants from the oracle) and runs the existing `route_asset_registration`
  with the signer: the 9 refusals match status for status (0x158, 0x156,
  0x178, 0xf4); for the 26 handler runs the registration is
  `Existing(xyz)` with the signer as caller and the deployer as owner, and
  `register_asset_record_flag` gives the handler's `+0x34` byte and the
  flag of all 18 committed records.
- `dispatcher_returns_the_transfer_failure_with_the_record_kept` (hl-node)
  replays the 15 transfer runs with `pay_registration_fee` and the signer as
  payer (2 by a sub-deployer): status (`0xe` for success, `0xf:0x18f`
  otherwise, 5 kept records), every spot row and `token_fees_collected` agree.

Target corruption controls (`--self-test`), each changes its vector: `add cl,
cl -> add cl, dl` at `0x2c4882f` (the handler-argument check fails), disabled
test `cmpb $0 -> $1` at `0x2c4835f`, name bound `0x65 -> 0x66` at
`0x2c47764`, error tag `0xf -> 0xe` at `0x2c492b5`. A changed oracle row is
detected.

Rust mutation controls (`mutants.sh`, temporary copies), each fails its
replay: raw 0 not doubled; raw 1 doubled; disabled check removed; selector 8
replaced by 9; the signer passed as owner; the transfer's token bound `>=` ->
`>`; `hold + price <= total` -> `<`.

## Results and limitations

- Answer: no. From the handler up to the per-action loop of `0x2c71250`, no
  code undoes the commit; the dispatcher returns the handler's `0x18f` as its
  error result and the appended record (row and state) stays. The Rust model
  matches this: `register_after_stake` commits before `pay_registration_fee`,
  and nothing reverts it.
- Not established: frames above `0x2c71250` (a block-level snapshot is not
  excluded); the adapter's RegisterAsset arm and the admission checks of
  `0x2c1c680`; the field names behind image `+0x74` and the record flag
  (raw 0 encodes 0/2, raw 1 passes the byte through; only 0 and 1 were run);
  gas-priced requests; the PrepareNew route through the dispatcher.
- No byte window, no identity credit, no gate change.
- Next question: run the adapter `0x29467e0` on the RegisterAsset variants of
  the signed action (arm table `0x5fe548`) to name the fields behind the raw
  0 / raw 1 images, then wire RegisterAsset (Existing route) into hl-node's
  block actions with `route_asset_registration`, `register_after_stake` and
  `pay_registration_fee`.

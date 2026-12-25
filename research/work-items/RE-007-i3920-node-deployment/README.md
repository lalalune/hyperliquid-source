# RE-007 · #3920 · DEX deployment from signed blocks

Can a spot token listed in a local block become the collateral for a new
HIP-3 row, and do later actions resolve the same row after a restart?

Target `dex-registry` on Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Offline integration base `3ec973d625a1aced38545d4d46000651ed099323`.
[Source hashes](sources.sha256.txt) identify the files tested on top of it.
The work changes `src/hl-node` and exposes the existing pre-deployment
check in `src/exchange/src/stake_requirement.rs`. Five packet manifests
tracking the node library, ledger and lockfile follow those files.

## Observations

[verify.py](verify.py) hashes the target, reads its ELF unwind records,
decodes each entire named FDE with Capstone, then checks selected
instruction boundaries, arguments, call destinations, relative table
offsets and indirect slot bindings. [static.log](static.log) records
16 FDEs spanning 41,890 bytes, 100 selected instructions, eight signed
i32 table entries and two admission bytes. It includes four locally
damaged copies of instructions for the dispatcher, count, legacy boundary
and store. Each failed the site check. All locations below are ELF VAs.

* User action indices 27 and 68 both read 3 from `0x79dd60`. Index 68
  in `0x79b6e0` reaches `0x36c5aee` and slot `0x64e8fa0`. In `0x37bdec0`
  raw variants 0 and 1 and the range 3 through 16 cost one. The
  `0x609f00` entry passes the action at +8 to `0x2c1c680`.
* The wrapper calls `0x2a8ab70`, uses +0x3ca0 on a miss and checks
  +0xb78 before dispatch. The refusal at `0x2c1c916` writes 0x120.
  `0x2947ff0` runs before class admission at `0x2c1c9ac`. The adapter
  at `0x2c1c9e1` receives the original address. See the
  [existing wrapper analysis](../action-dispatch-prior-key-wrapper-115/README.md).
* Both registration variants reach `0x2948061` through `0x5fe5ac`.
  The length at +0x88 fails at 101 with tag 0x158. The existing row
  lookup via `0x446af70` precedes the +0x378 and +0x408 checks. The
  proposed Star byte at +0x3d is read on the fallback path at `0x29485a6`.
  At `0x2c46dc4` the call to `0x38b3f90` clears r8d. The registration
  step therefore supplies no optional reference-oracle configuration.
* Cap arm 7 goes to `0x294811a`. `0x2c66fe0` rejects 10,001 entries
  before looking up the first symbol. It calls `0x2c66560` on each
  visited key. The latter checks the 100-byte bound, DEX and symbol.
  Mixed indices and an empty map both return 0xf8. The handler calls
  the grouping routine again at `0x2c4786b` and selects 14 at `0x2c478ad`.
  The calls at `0x2c49015`, `0x2c490a3` and `0x2c4912b` authorize,
  [resolve](../RE-010-node115-set-oi-caps-resolve/README.md) and
  [apply](../RE-010-node115-set-oi-caps-apply/README.md) the map.
  `0x4485840` indexes the oracle with the remainder modulo 10,000.
  The stride is 96 and the multiplier is at +32. A missing OI entry
  takes the zero path at `0x4485968` and still tests the sign of r14.
* Spot arm 9 is necessary for a newly listed token whose nonzero
  deployer fee prevents quote enablement. Tables `0x60aeac` and
  `0x60ae6c` select the token at +0x20. Table `0x5fe5f4` sends this
  arm to `0x2948a4f`. The range failure 0xfa precedes 0x158 for a
  string over 100 bytes. `0x2948a7a` calls `0x421e240` via slot
  `0x64e50c8`. It uses the same percentage conversion as
  [builder fees](../RE-004-node115-approve-builder-fee/README.md)
  with scale 1,000 and parse failure 0x13b.
* `0x2c58880` rejects values above 100,000 and normally requires a
  strict decrease. Mode 3 with index at most 195 allows an initial
  setting from zero, then forbids resetting to zero. Rejections
  use 0xee. A success writes +0x118 of the 0x158-byte token row.

## Reconstruction

`NodeEngine::set_deployment` installs an explicit local snapshot.
`DeployInputs` supplies the limits, extra name sets, auction, switches,
class records and remaining role inputs. The optional spot tables describe
market and token deployment state. Entries in the engine's account,
vault, staking, validator, token, spot balance, book and quote maps are
read at application time. The effective user comes from at most two
vault links or the subaccount owner on a first lookup miss. Restrictions
check both addresses. Deployment uses the original caller, with the DEX
owner supplying stake for a delegated registration. The signer pays.

`src/hl-node/src/block_actions.rs` selects six perpetual operations.
`perp_deploy.rs` handles `RegisterAsset`, `RegisterAsset2`, `SetSubDeployers`,
`SetOpenInterestCaps`, `HaltTrading` and `DisableDex` against one
`DexRegistry<Market>`. Both registration formats use the same route,
fee, deployment, stake and asset append checks. Related offline evidence
covers the [route](../RE-007-i3920-register-asset-route-checks/README.md),
[reserve and fee](../RE-007-i3920-register-asset-handler/README.md),
[creation refusals](../RE-007-i3920-dex-creation-limits/README.md),
[successful staging](../RE-007-i3920-dex-creation-success/README.md)
and [post-commit transfer](../RE-007-i3920-register-asset-transfer/README.md).
The two creation paths build the asset table, global asset entries and
three oracle lanes. Existing rows retain their deployment class.
Sub-deployer grants go through the registry permission selector.
Cap resolution visits ordered keys before the first write.
[Halt](../RE-010-node115-exchange-halt/README.md) and
[disable](../RE-010-node115-exchange-disable/README.md) cover the empty
positions and empty orders of these newly created markets.

The [token module](../RE-007-i3920-spot-token-registration/README.md)
accepts both registration forms. The [market module](../RE-007-i3920-spot-collateral/README.md)
accepts four additional spot operations including the share setter above.
A newly registered token can be listed, have its fee lowered, qualify as
a quote token, and serve as collateral for a new DEX. All actions use the
same token index. The engine distinguishes an action rejection after a
commit from an unsupported block. The former retains earlier writes and
charges replay weight. A refused block restores the prior ledgers.

The optional `Ledgers` tail is local checkpoint storage. Omitting it
preserves the old encoding. `perp_deploy/checkpoint.rs` restores each
row using `dex_registry::reload::decode_exact` and reconstructs derived
indices, Star overrides, global IDs and oracle lanes. It rejects duplicate
DEX names, duplicate active owners, invalid spot indices, inconsistent
listings, invalid cap IDs or values, corrupt metadata and noncanonical
framing. The Main oracle names come from `PerpLedger`. No second copy of
the Main markets is stored.

## Replay

From the repository root, with the pinned artifact, Capstone 5 and the
Linux Rust 1.95.0 dependency cache and native RocksDB prerequisites:

```sh
p=research/work-items/RE-007-i3920-node-deployment
python3 -B "$p/verify.py" | diff -u "$p/static.log" -
sha256sum -c "$p/sources.sha256.txt"
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --lib
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test block_actions
cargo +1.95.0 test --locked --offline --manifest-path src/dex-registry/Cargo.toml
```

The [Linux run](offline.log) passed 394 library tests, 21 block-action
integration tests and 98 DEX registry tests including doctests. The
20 deployment scenarios in [deployment_tests.rs](../../../src/hl-node/src/engine/deployment_tests.rs)
use synthetic addresses and signatures. For signed blocks the harness
maps each recovered address to the test user through the agent tracker.
No private keys, chain traffic or target execution are involved. Disk
round trips persist and reopen local checkpoints and compare the height,
ledger bytes and recomputed state root.

Controls include 1,999 versus 2,000 registry slots, 100 versus 101 assets
on testnet, reserve exhaustion, a delegated payer with and without the
owner's stake, a late failed transfer, a 10,000 versus 10,001 key map,
mixed PDIs, misordered entries, disabled rows and the settlement deadline.
Two earlier test assumptions failed. The name `usd` was reserved (0xf0),
and a second halt one millisecond later hit the shared cooldown (0x7d).
The corrected tests keep both failures and check success with `xyz`
and at exactly 300 seconds respectively.

## Delegated fee lookup

The owner supplies stake and the caller pays the listing fee. The two
addresses originally had equal available balances. Replacing the
preflight caller lookup with the deployer lookup still passed. The new
fixture gives only the owner enough funds, requires 0x18f with the
registry unchanged, then gives only the delegate enough funds. The
delegate pays 300 and retains the 80 on hold. The owner keeps its one
unit. This tests the preflight and debit independently.

The [Linux mutation run](mutations.log) records the original miss and
the subsequent 23 cases. Each case replaces one source expression,
builds and runs the indicated single test, then restores the file. All
23 compiled and failed their assertions. After restoring all three
modules and checking their hashes, the full library passed 394 tests.
The first attempt to check restoration used two Cargo test filters and
was rejected by Cargo. The final invocation uses no filter. Only the
test fixture changed since [the first run](offline.log).

## Limits

The tests provide the initial deployment inputs and seed a two-sided
spot book where the quote check needs prices. They do not recover those
inputs from a live node snapshot. Only locally created HIP-3 rows with
empty position and order sets are supported. Open interest is zero on
that domain. Live settlement, cancellation side effects, trades on those
markets, complete receipts, unsupported deployment variants and the
target's full persistence format remain outside this result. The action
decoder declines duplicate cap keys pending proof of the upstream
deserializer rule. These are offline behavioral checks. No new matched
function, compiler equivalence or progress gate is requested.

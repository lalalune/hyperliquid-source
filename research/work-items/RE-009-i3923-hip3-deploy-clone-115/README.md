# Derived Clone of Hip3DeployAction, the copy at 0x3d1f0b0 (#3923)

Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static
analysis only; the captured node was never executed.

### Result

`0x3d1f0b0..0x3d208ff` (6,223 B; on the abci part 2 list by address) is `<Hip3DeployAction as Clone>::clone`, the
callee of the Hip3Deploy arm of the unregistered `Action::clone` copy at `0x3d17fc0` (call at `0x3d1929c`). The
harness in this packet compiles it to a body of the same length whose bytes equal the node outside the relocation
fields: 5,783 B raw-equal, every call, GOT, jump-table and data operand checked by `clones.py` (the checks of
RE-008-alt-state-decoders/census.py). First party, component action-wire, like the SpotDeployAction clone.
1 window, 6,223 B, newly registered (the extent was unregistered on origin/main when this packet was written).

Not matched: `0x5b58140` (6,219 B, callee of the registered `Action::clone` at `0x5b3ea20`, on the action-wire part
lists). The same build gives a second copy of 6,372 B in another unit, which differs from it in stack slots and
register choice. Not registered.

### How the harness differs from RE-005-i3912-action-clone

`harness/` is that packet's harness with four changes (`diff -r` of the two harness trees shows only these):

- The seven per-coin list variants of `Hip3DeployAction` (`SetMarginTableIds`, `SetOpenInterestCaps`,
  `SetFundingMultipliers`, `SetFundingInterestRates`, `SetFundingClamps`, `SetMarginModes`, `SetDeployerFees`)
  hold `UnvalidatedMap<PerpCoin, V>` (a BTreeMap, the harness `L1Map`) instead of `UnvalidatedVec<(Coin, V)>`:
  the node calls a BTreeMap clone in each of those arms.
- `Hip3StarProxyOperation::CancelAll.assets` is an `Option`: the node tests the capacity niche before copying.
- `SetSubDeployerInput.allowed` is `Option<bool>`. The node clones the 22-byte rows field by field: a 2-byte load and
  store of offsets 0..2, then the 20-byte address at offset 2. With `allowed: bool` the build copies the 22 bytes as
  one block (control B in `offline.log`). An `Option` on `variant` instead gives the same row copy in a standalone
  probe (not committed), so the binary does not show which of the two fields is the `Option`. The node's strings
  name the fields `variant` and `allowed` and the struct `SetSubDeployerInput with 3 elements`.
- `main.rs` no longer takes the addresses of the `Hip3DeployAction`, `Hip3StarProxyOperation` and
  `Hip3StarOperation` trait functions. The node inlines the two star-operation clones. The Hip3DeployAction clone at
  0x3d1f0b0 does not copy the return pointer into rax before its one `ret`, as for an internal function whose
  address is never taken (LLVM gives those its fast calling convention, which has no sret return). With the address
  taken the build has `mov rax, rbx` there and is 6,226 B (control A). This is a build device; it does not show
  where else the node uses the clone.

Inference only: the stand-in types reproduce the clone code; the real names of the map key and value types are not
shown by these bytes.

### Replay

```sh
P=research/work-items/RE-009-i3923-hip3-deploy-clone-115
export CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$PWD/work/target-hip3clone RUSTFLAGS="-C save-temps"
(cd $P/harness && cargo +1.95.0 build --release --offline --locked)
python3 $P/clones.py --verify --rebuild $CARGO_TARGET_DIR/release/deps --build cgu16
python3 tests/test_hip3_deploy_clone_115.py
```

Build: rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, 16 codegen units (the harness profile), legacy symbol
mangling, prefixed jemalloc. `offline.log` holds the commands and outputs, including the two controls;
`normdiff.py` prints the normalized instruction diff used for them. No gate changes.

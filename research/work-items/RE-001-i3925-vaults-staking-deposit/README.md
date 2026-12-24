# RE-001 #3925: staking deposit handler `0x55976a0`, `0x5597270` and `0x2c3d2e0`

- Target: node #115 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Component: `vaults` (issue #3925) for the first two, which are on its list of uncovered FDEs. `0x2c3d2e0` is the
  same handler reached from the `exchange` wrapper `0x2c6bbf0`, and is registered under `exchange`.
- Windows: three complete `.eh_frame` FDEs (946, 1,062, 946 B) in `research/byte-windows/vaults-3925-dec24.json`.
- Result: each rebuilt post-ThinLTO function has the FDE length and is **equal outside its relocation fields**
  (raw-equal 888 of 946, 1,000 of 1,062 and 876 of 946 B; 212, 227 and 212 instructions, all in sequence).

## Prior work

`RE-010-node115-exchange-token-action` describes the caller of `0x2c3d2e0`, `RE-010-i3924-cdeposit-rate-gate` the
callers of the other two. The two `loc-edge` notes (`5597650`, `5597a0c`) give the panic location of the token
lookup. None of them compiled the handler.

## Reconstruction (`harness/l/src/body.rs`)

```rust
counted(ex, |ex| {                                                    // counter at +0x58
    let amount = check_amount(amount)?;                               // 0x154, < u64::MAX / 20
    transfer(user, amount, ex)                                        // 0x5597270: .map(|token| log ..)
})
// transfer:
let token = ex.spot.staking_token().map_or(Err(L1Err::NoStakingToken), Ok)?;           // 0x10a
if amount == 0 { return Err(L1Err::ZeroAmount) }                                       // 0x30
if !ex.spot.hold_fits(*user, token, amount) { return Err(L1Err::InsufficientBalance) } // 0x2d
ex.staking.credit(now, *user, amount)?;                                                // 0x141, 0xc3
if !ex.spot.try_hold(*user, token, amount) { return Err(L1Err::InsufficientBalance) }  // 0x2d
apply_delta(&mut ex.spot, *user, token, 1, amount, px);
ex.sink.send(vec![*user], &time, &hash, Event::StakingTransfer { .. });                // event tag 22
```

`l` and `l2` compile the same body for two state layouts. The first and third windows use the same rebuilt function:
the two targets differ only in relocation fields.

| Finding | #115 evidence |
| --- | --- |
| The missing-token error is built before the flag is tested and dropped when a token is present | `0x55976ee` stores 0x10a, `0x5597707` calls the error drop glue |
| A stake whose lock time is later than the block time refuses the deposit (0x141); otherwise the lock is cleared | `0x5597795..0x55977fe`, three-field comparison (date, seconds, nanoseconds) |
| The stake is credited before the spot hold is taken; if the hold then fails, the handler returns 0x2d without undoing the credit | `0x5597811`, then `0x5597841..0x5597849` |
| The amount check is outside the part whose result `0x5597270` tests before its second sink call | 0x154 is stored directly (`0x55973a9`), every other tag goes through `r13w` to one store (`0x559760c`) |
| The second sink call gets context, meta, amount, token, user and kind by reference | `0x55975ac..0x55975fc`; `0x51fbe10` reads the same offsets |

### Inferred, not observed

- All names, including "staking": the event is variant 22 and the map is keyed by user with `{amount, lock}`.
- Declaration order `context, kind, user, amount, token, meta` of the second sink argument, from the store order.
  It may be a closure capture instead of a struct.
- Codegen-unit placement: `i3925sv` and `i3925sw` use one codegen unit. `boundary0`, `boundary`, `weight` and `other`
  give stand-ins their size, linkage and callers. They are harness devices, not recovered code.

### Not reconstructed

- Every callee except the two std panics is a stand-in and only its call shape is compared: `0x3bf4fa0`, `0x3bf4b00`,
  `0x3bf61d0`, `0x3bfa910`, `0x3cd7640`, `0x3f166d0`, `0x421dc00`, `0x421b2e0`, the sinks `0x3fbb2a0`, `0x51fb310`,
  `0x51fbe10`, and the error drop glue `0x5630000` / `0x2c94f00`. `census.json` lists each one.

## Reproduce

From the repository root, rustc 1.95.0, offline, 0 registry packages, std only. No jemalloc is linked and nothing is run.

```sh
P=research/work-items/RE-001-i3925-vaults-staking-deposit
sh $P/rebuild.sh work/sd-target          # new empty directory
python3 -B $P/packet.py --packet $P --verify
(cd $P && sha256sum -c MANIFEST.sha256)
```

`packet.py` is unchanged from `RE-001-i3925-vaults-create-vault`. `offline.log` has the output of these commands and
four controls: three break a match, the fourth does not and is kept as a negative result. No runtime behaviour is
claimed.

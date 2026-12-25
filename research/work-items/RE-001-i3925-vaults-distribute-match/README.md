# RE-001 3925: vault distribution 0x44a97b0 (matches outside relocation fields)

Linux x86-64 node 115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses. MIT. Static analysis and
independently built Rust only. rustc 1.95.0 (59807616e 2026-04-14), opt-level 3, overflow checks, ThinLTO, 5 codegen
units for the crate of the function.

## Result

The compiled reconstruction of the distribution of a vault to its followers, `[0x44a97b0, 0x44aad40)` (5,520 B, 1,148
instructions), has the same length and the same bytes as node 115 outside the ELF relocation fields of the rebuilt
object: 5,068 of 5,520 bytes are raw-equal, the other 452 lie in the 114 masked relocation fields (456 bytes), and
`packet.py --verify` rejects all 5,064 one-bit changes of the other bytes. The numbers are in [offline.log](offline.log).
The window is `node115-i3925-vaults-44a97b0` (research/byte-windows/vaults-lead.json); the range had none before.

Masked fields are not predicted by a link: each relocation value is decoded from node 115 and its destination is checked
against what the object names. Panic Locations differ in content, because the harness names its own file and lines.
Node 115 names `l1/src/vault/mod.rs` 517:50, 525:50 and 526:79, `l1/src/qtys/mod.rs` 834:1 and 847:1, and
`l1/src/qtys/impl_ntl.rs` 70:1.

## What the function does

`harness/dist/src/lib.rs` is the source. Amounts are in units of 1e-6 USD.

- A given amount below 10,000,000 is refused with U19, one above the limit from `0x44ac610` with U18. Without an amount
  the vault pays out everything it can withdraw (`0x446bdd0`), and U20 refuses this unless that equals its equity.
- Equity is the value of the vault (`0x44a9430`) plus the values of its children. Zero or less gives U18, in both cases.
- The amount leaves the ledger of the vault (U52 if it is not withdrawable). If the equity is then zero, the flag at
  vault +0xb4 is set.
- A follower's ledger change is its share times the amount, and its basis change is its deposit times amount / equity.
  Commission is their difference times the rate at vault +0x70, not below zero, and goes to the leader. A change that
  is not positive is logged and still applied.
- The rounding remainder is settled at the end: the leader pays a positive one, the vault gets a negative one.
- The result maps each user to its ledger change. The vault's own entry is minus the amount.

## How it was reached

The harness is the one of [RE-001-i3925-vaults-deposit-core-match](../RE-001-i3925-vaults-deposit-core-match/README.md)
plus the crate `dist`. The deposit core and the withdraw gate built from the same harness are the controls: both still
verify against their windows. These choices were needed for equal bytes. They fit the target, but do not prove its source:

- The shares are multiplied by `signed(units) as f64`, a second conversion next to the `units as f64` of the ratio.
  With one shared value two registers are swapped in the first clamp (1,130 of 1,148 instructions equal).
- The amount helpers live in another crate than the function. The two ledger calls use their own copies, because the
  target has a second set of Location and vtable constants for them.
- `ballast` in `dist` is not in the target function. It is a map clone that changes how rustc groups the small generic
  functions into codegen units. Without it the two loops over the children are laid out differently (5,456 B).

Callees are stubs with the calling contract only (`0x44a9430`, `0x44ac610`, `0x446bdd0`, `0x447db40`, `0x4472ea0`), not
reconstructions. The map functions `insert`, `entry` and `or_default` in this build are not equal to the target's
either. `census.json` gives the verdict for each reference.

## Reproduce

```sh
p=research/work-items/RE-001-i3925-vaults-distribute-match
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash $p/rebuild.sh "$(mktemp -d)"
python3 -B $p/packet.py --verify
python3 -m unittest tests.test_vaults_distribute_match_115
```

No gate is changed.

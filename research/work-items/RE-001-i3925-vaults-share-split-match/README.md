# RE-001 3925: settlement of a share withdrawal 0x44af2f0 (matches outside relocation fields)

Linux x86-64 node 115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses. MIT. Static analysis and
independently built Rust only. rustc 1.95.0 (59807616e 2026-04-14), opt-level 3, overflow checks, ThinLTO.

## Result

The compiled reconstruction of the settlement of a share withdrawal, `[0x44af2f0, 0x44b04b6)` (4,550 B, 954
instructions, `l1/src/vault/mod.rs` 745:58), has the same length and the same bytes as node 115 outside the ELF
relocation fields of the rebuilt object. 4,176 of 4,550 bytes are raw-equal. The other 374 all lie in the 95 masked
relocation fields (380 bytes): 0 differing non-relocation bytes. `packet.py --verify` rejects all 4,170 one-bit changes
of the other bytes ([offline.log](offline.log)). The window is `node115-i3925-vaults-44af2f0` in
`research/byte-windows/five-vaults-1225.json`; the range had none before.

Masked fields are not predicted by a link. Each relocation value is decoded from node 115, and its destination is
checked against what the object names. The panic Locations differ in content, because the harness names its own file and
lines: node 115 names `l1/src/vault/mod.rs` 745:58, `l1/src/qtys/mod.rs` 834:1 and 847:1, `l1/src/qtys/impl_ntl.rs`
26:1 and 70:1.

## What the function does

`harness/split/src/lib.rs` is the source. Amounts are in units of 1e-6 USD, `ratio` is the part of the vault's equity
that the user withdraws.

- Equity is the value of the vault (`0x44a9430`) plus the values of its children. The amount taken is equity minus
  (equity minus ratio times equity), each step checked.
- Without a follower row for the user the result is None.
- If the vault cannot withdraw that much (`0x446bdd0`), the amount is cut to what it can and the ratio is scaled by the
  same factor. The missing part is kept as the gap.
- None if the ratio is then above the follower's share. The basis is the follower's deposit times ratio / share; a
  negative basis gives None.
- The amount leaves the ledger of the vault (error U52, dropped, gives None).
- `0x44ad9e0` gets the negated amount, with the equity from before, and updates the shares. Then the follower's deposit
  falls by the basis and its net amount by what it is paid.
- Commission is (amount - basis) times the rate at vault +0x70, not below zero. The leader is credited with it if it is
  above zero, the user with the rest.
- The result is `{ event V5 (requested, commission, requested - amount - gap, basis, paid, vault, user), paid }` and, if
  there is a commission, a second event V7 (commission, leader). Both events have the same 0xb0-byte type; the caller at
  `0x2c41138` copies the second one from +0xb8.

## How it was reached

The boundary types are those of
[RE-001-i3925-vaults-distribute-match](../RE-001-i3925-vaults-distribute-match/README.md). Earlier packets on this
function are [RE-010-i3925-vaults-share-split](../RE-010-i3925-vaults-share-split/README.md) and
[vaults-split-body-115](../vaults-split-body-115/README.md). These choices were needed for equal bytes. They fit the
target, but do not prove its source:

- `ratio` is the third parameter. As the last one it is spilled two instructions earlier (953 of 954 equal).
- The error of the vault debit is bound (`Err(_error)`). With `Err(_)` its stack slot is live longer and the frame grows
  by 0x20.
- The two searches in the small map are one function, so `get` and `get_mut` share a closure.
- The context for `0x44ad9e0` is a temporary, not a variable.
- The step over the child vaults (`harness/step`) is compiled in another crate, with 2 codegen units. The function's
  own crate has 1, so that `BTreeMap::get_mut` is inlined into it. If both are in one unit, only the loop over the
  children differs (4,537 B, 929 of 954 instructions equal). This crate split is an arrangement of the harness, not a finding
  about the target's crates.

Callees are stubs with the calling contract only (`0x44a9430`, `0x446bdd0`, `0x447db40`, `0x4472ea0`, `0x44ad9e0`,
`0x44e0810`, `0x4524e40`), not reconstructions. `census.json` gives the verdict for each reference. No behavior was run
here.

## Reproduce

```sh
p=research/work-items/RE-001-i3925-vaults-share-split-match
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
bash $p/rebuild.sh "$(mktemp -d)"
python3 -B $p/packet.py --verify
python3 -m unittest tests.test_vaults_share_split_match_115
```

No gate is changed.

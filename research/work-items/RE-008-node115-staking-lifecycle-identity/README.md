# RE-008 #3928: validator lifecycle, exact extent

Component `staking`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the node was not run. The identity gate stays false.

| Function | FDE extent | Size | Relocations |
| --- | --- | ---: | ---: |
| `lifecycle` | `0x3c3d480..0x3c3f412` | 8082 | 80 |

`records.json` holds the byte counts. All 7,762 bytes outside relocations are equal, and each
relocation's target destination is checked separately. The CFI and the 220-byte exception table
are equal. The linked bytes are not claimed equal. Names are ours. This function had no registered
window before; [an earlier attempt](../RE-008-i3928-reward-lifecycle-identity-attempt/) stopped at 674
of 1,517 instructions.

## Behavior

`fn(state, chain, now, user, action) -> Result<(), error>`. Offsets are in the state.

- **Register.** Error `0x96` if there are more than 999 profiles (`+0xd0`). The profile is checked,
  the user is activated, then the profile and a times row (`+0x288`: now, and a fixed early date as the
  last change) are stored. The signer is jailed unless the flag in the action is set.
- **Change.** The commission limit is tested first, then the profile must exist (`0x95`). A supplied
  name may have 100 bytes and a description 1,000 (`0x158`). Missing fields keep the old value, and the
  merged profile is checked. A new signer needs `may_change` (`0x155`). If an address or a signer was
  supplied, even the same one, the user's own last change (`0x135`) and the last change of anybody
  (`+0x350`, `0x136`) must be old enough, by the seconds at `+0x348` and `+0x340`. Both become now. A
  supplied address jails the signer unless the flag is set. A new signer retires the old one.
- **Unregister.** Error `0x144` if the stake total of the user (`+0x110`) is not zero. This is tested
  before the profile is looked up. Then the user leaves the active map (`+0x10`), the profiles and the
  times, and the signer is retired.

`src/node115-staking/src/validator_lifecycle.rs` has the same tags, limits and order in these arms.
It keeps the stake total inside the profile row, so the order of the two unregister checks cannot
show there. `src/` needed no change.

## What made it match

- A library crate under a small final crate, with no `#[inline]` on `L1Map::get`, `get_mut` and `len`.
- The name and the description take different forms. Only the name uses `?` inside its `match`.
- An error conversion after the commission check and after the description. Here it is the identity.
- **A tested call at the start of `Unregister` that leaves no instruction.** LLVM inlines
  `VecDeque::remove` (cost 210, limit 250) unless the block is cold, when the limit is 45. The extra
  branch makes the block cold, and both `VecDeque::remove` calls stay, as in the node.

## Same build

These 17 callees also match outside relocations and get no new credit here: `0x4554e80`, `0x4554cb0`,
`0x4555050` (ring searches), `0x4562050`, `0x4562190` (`VecDeque::remove`), `0x3712d20`, `0x3903310`,
`0x3db1470`, `0x3dcf5a0`, `0x387d5c0`, `0x3934a00`, `0x3933480`, `0x3d11330`, `0x3ceaf10`, `0x454a910`,
`0x3f1a500` and `0x3708660`.

## Not claimed

- What the vanished call in `Unregister` is. `unknown_check` is a placeholder that becomes a constant
  after import. It is inferred from the inlining of the two later calls, not from an instruction. Other
  sources may give the same bytes.
- The two error conversions. They are inferred from register order only.
- `check` (`0x3c3a700`), `insert` (`0x3cdd700`), `remove_row` (`0x3ce5780`) and the error drop
  (`0x3d08df0`) have another size in this build. The tree step `0x390c0c0` has the node's size but not
  its bytes. They are tied to the node by position and destination only.
- `activate`, `jail` and `retire` are stand-ins with the right signature. `may_change` and `add_secs`
  are only declared.
- Only the `UserError` tags named above come from the node. Its other variants are invented so that its
  size and drop glue fit.
- What the lazy cell at `0x64f01c0` holds. This function only makes sure it is initialized.
- The panic location, the message text and the initializer vtable are checked by address, not by content.
- `users`, `std_users`, `sorts`, `vecs`, `ba`, `deq` and the `ballast!` functions are scaffolding that
  sets the codegen-unit split. Other splits give other bytes. The original's layout is unknown.
- All original names, and the padding fields of `Staking`.

## Reproduction

Needs the node artifact and rustc 1.95.0 (59807616e).

```bash
python3 -B research/work-items/RE-008-node115-staking-lifecycle-identity/verify.py
python3 -B -m unittest tests.test_node115_staking_lifecycle_identity -v
```

`--static` skips the rebuild. Both modes reject every single-byte change outside relocations
and every moved destination. The full mode builds twice and also rejects seven source edits.

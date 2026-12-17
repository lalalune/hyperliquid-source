# RE-010 #3919: a delegation's 0x10b refusal can follow a +0x228 container conversion

- Component ID: `exchange` (the ledger call `0x3c34fd0` that TokenDelegate `0x2c68bb0` and the validator registration
  wrapper `0x2c6bad0` reach through slot `0x64e7e70`), validating the landed `node115-staking` model
  `DelegationState::delegate_or_undelegate_at` and `available_to_delegate`
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: `30fee7710a101e44c9812653c913cab387a0eeb5` (main when the table was derived)
- Claim status: observation for the table and the censuses (target bytes interpreted; the history lookup and the
  three conversion host calls stubbed by their contracts); unresolved items listed at the end
- Scope included: `0x3c34fd0` in mode 2 (delegate) from `0x3c355e1` to its call of `0x4221f40` at `0x3c35950`; the
  hybrid entry `0x3cd7640` and the searches `0x4556850`, `0x3900830`, `0x4557ad0`, `0x4554cb0`, `0x4555050` as real
  code; `0x4221f40` up to its `0x10b` test (`0x4221f40..0x4221f9a`) and its `0x10b` exit `0x42226d2..0x42226ea`.
  Excluded: the bodies of the host calls `0x3dd3f30`, `0x3904b80`, `0x387cdd0`, everything of `0x4221f40` after
  `0x4221f9a`, and the undelegate modes.

This answers the open item of `RE-010-node115-delegate-refusal-frontier`: whether a `0x10b` refusal of the ledger call
follows a write.

## Reproduce

```sh
python3 research/work-items/RE-010-node115-delegate-balance-frontier/verify.py
(cd research/work-items/RE-010-node115-delegate-balance-frontier && sha256sum -c MANIFEST.sha256)
cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml --test delegate_balance_frontier
bash research/work-items/RE-010-node115-delegate-balance-frontier/mutants.sh
```

Ubuntu 24.04, Python 3.12.3 with `tools/x86_115.py`, rustc 1.95.0 (`offline.log`). `verify.py --write` regenerates
`balance.tsv`; without it the derived table must match byte for byte. The binary is never executed.

## Evidence

Static checks in `verify.py`: exact FDE extents of the eleven functions named above and the history lookup
`0x3be6f50`; 38 instruction witnesses and the original byte of every control; the call census of `0x3c355e1..0x3c35955` (eight direct sites and the
`memcmp` call at `0x3c35731`). The runtime-flag block `0x3c357e6..0x3c3587a`, whose `movb $1,0x18(%r12)` at
`0x3c3586f` is the only store outside the frame in that window, is entered only from `0x3c353bc` and `0x3c353d9`,
both after the `0x4221510` call at `0x3c35330`; so `0x3cc6990` (`0x3c35845`) and `0x3cc6020` (`0x3c35855`) are not on
the delegate path and need no stub. `0x4221f40` stores only into its own frame before `0x4221f9a`, and its `0x10b`
exit stores only the tag through `rdi` (`0x42226d2`). `0x4556850` and `0x3900830` store nothing outside their frames.

The function is interpreted from its entry with every front check passing (`rdi` = output, `rsi` = state, `rdx` =
the argument block: `+0` mode 2, `+0x10` amount, `+0x24` user, `+0x38` validator). Every write outside the stack, the
output record and the stub-owned buffers is logged. 24 scenarios (`balance.tsv`):

| Step | Address | Result |
| --- | --- | --- |
| key | `0x3c355e1` | `[rsp+0x30]` = block `+0x24`, the user (`0x3c35158`, `0x3c35172`) |
| balance `[state+0x228]` | `0x3c35614..0x3c35693` | ring (`0x4556850`, 0x30-byte rows) or tree (`0x3900830`); the first value word; missing or index past the length: 0 |
| pending `[state+0x268]` | `0x3c35696..0x3c357dd` | ring (`0x4557ad0`, 0x28-byte rows) or the inline tree search; null root or missing: none |
| available | `0x3c35889..0x3c3588e` | balance minus pending, 0 on borrow (`cmovb`) |
| entry | `0x3c358ad` | `0x3cd7640(rsp+0x90, state+0x228, user)` |
| argument block | `0x3c358b2..0x3c35945` | `+0x40` amount, `+0x50` available, `+0x64` user, `+0x78` validator |
| test | `0x4221f88..0x4221f94` | available below the amount (unsigned, strict): `0x10b` into the caller's record, which `0x3c359a7` copies out (0x70 bytes) |

14 rows refuse with `0x10b`, 10 reach `0x4221f9a`. Six rows write the `+0x228` header before the test, all inside the
hybrid entry:

- demotion of a tree with fewer than 0x20 rows, a null root included: `0x3cd7687`/`0x3cd768f` take the root and the
  length, `0x3cd7793..0x3cd77a2` store the ring header `{cap, ptr, 0, len}`;
- promotion of a ring of 0x40 rows when the user is missing: `0x3cd77ed..0x3cd7803` store an empty ring
  `{0, 8, 0, 0}`, `0x3cd7916..0x3cd7927` store `{niche, root, height, len}`.

Five of the six then refuse with `0x10b` (`ring_64_missing`, `tree_31_hit_short`, `tree_31_missing`,
`tree_null_root`, `tree_31_pending_short`). In all 24 rows the logical rows of `+0x228` are the same before and after,
the pending map is unchanged and no other state byte is written; rows without a conversion write nothing before
`0x10b`. A zero amount passes the test without a balance row (`0 < 0` is false), and a pending amount above the
balance floors at 0.

Stub contracts: `0x3be6f50` returns a non-null history row; `0x3dd3f30` returns the rows in key order as
`{cap = len, ptr, len}` (an empty `Vec` as `{0, 8, 0}`); `0x3904b80` returns `None`; `0x387cdd0` returns
`{root, height, len}` of a staged tree of the ring's rows. The stubs check their arguments: the demotion receives the
original root, height and length after the header was taken, the promotion the original rows after the header was
emptied. The node deallocation and row allocation inside the host calls are not interpreted.

Corruption controls, each changing the table (rows changed): `0x10b` test inverted at `0x4221f95` (24), tree bound
`0x20` to `0x1f` at `0x3cd7670` (4), ring bound `0x3f` to `0x40` at `0x3cd77d3` (1), pending floor inverted at
`0x3c35890` (5), balance ring missing test inverted at `0x3c3565f` (15), pending ring missing test inverted at
`0x3c357a9` (14).

## Implementation and comparison

`src/node115-staking/tests/delegate_balance_frontier.rs` replays the 24 rows through `DelegationState` (no model
change): `available_to_delegate` equals the target's `+0x50` word in every row; the 14 refusals give `0x10b` and leave
the state equal to its clone; the 10 passing rows are not refused with `0x10b`. `mutants.sh` runs three model mutants
(strict test made inclusive, pending subtracted with wrapping, pending ignored); each fails the test.

The model keeps `user_balances` and `pending_withdrawals` as `BTreeMap<Address, u64>`: it holds only the rows, which
the target keeps, so the conversions have no model counterpart. Not measured: compiled-code comparison, ABI or layout
identity.

## Results and limitations

- 24/24 rows derived, 6/6 binary controls detected; 24/24 rows agree with the model; 3/3 model mutants killed. No gate
  is requested; all gates stay false.
- A `0x10b` refusal can follow a state write: the `+0x228` container conversion `0x3cd7640` makes at `0x3c358ad`
  (shape only, rows kept). Whether a refused action's conversion survives any outer rollback is not examined.
- The second and third words of a balance value (`+0x20`, `+0x28` of a ring row) are not read before the test; the
  amount and balance units are not established here.
- Next question: interpret `0x4221f40` past `0x4221f9a`. `0x3f166d0` (`0x4221fd2`) returns a pointer through which
  `0x4222002` stores a word reduced by the amount; which refusals, if any, follow that store?

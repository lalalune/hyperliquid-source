# RE-010 exchange stake inputs from account records

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which records supply the pre-deployment cap and usable balance to 0x2c59480?
`UserStakeSnapshot::with_account_state` in `src/exchange/src/stake_requirement.rs`
now reads the logical account state, volumes and subaccount keys. It preserves
the caller's four category inputs. Regression cases are in
`src/exchange/tests/stake_inputs.rs`.

## Observations

When CL is 4 the gate jumps straight to collection. Otherwise it searches
exchange +0x40a0 by the 20-byte address. Compact entries have stride 41
and the first byte after the key is the tested byte. On the tree path
0x35bdc20 returns a node and index and 0x2c59512 addresses the corresponding
21-byte value. A nonzero first byte returns 0x118 before volume evaluation.

0x4716880 selects the record at exchange +0x3c58. The initial address
and each address at child record +0x18, stride 0x40, reach 0x2a8ae60.
Each call sums two lanes across DEX records (0x510 stride, map +0x60,
values +0x50 and +0x58) and then spot (exchange +0x3f0, values +0x40
and +0x48). Only RAX enters the saturating child loop at 0x2c59622.
0x2c59672 admits equality at 2,000,000,000. Above that the tag is 0x119.
The names `scaled` and `raw` follow the same function in
`src/node115-schedule-cancel/lib.rs`. No dollar conversion is inferred.

0x2c598d0 calls 0x3c3bf50 through 0x64e7b50 with exchange +0xd88,
the original user and EDX zero. The map offsets below are relative to that
first argument. 0x64e7980 resolves to 0x4221a90.

| Operation | Native evidence | Observed result |
| --- | --- | --- |
| Liquid +0x228 | 0x3c3c0a3 | Missing gives zero |
| Delegations +0xf0 | 0x434f410, 0x4221c83 | Sum overflow discards the entire delegated contribution |
| Combine | 0x3c3c0d5 | Carry clears the option tag and skips withdrawal lookup |
| Pending +0x268 | 0x3c3c21b | Subtraction floors at zero |
| Compare | 0x2c598d6 | Absent or below R12 returns 0x11a, equality succeeds |

The staking crate's `user_total_delegated` saturates. Using that method
here would lose the distinction between a delegated sum of exactly u64::MAX
and a carry. The test driver reads the amounts without changing that crate.

## Evidence

- Change types: non-ui
- Test results: [records.json](records.json) records 712 logical inputs
  across three layouts, 2,136 comparisons and 11 detected single-byte
  mutations. Both volume words, the optional balance and requirement, and
  the final status agree. The status counts are 639 successes, 366 link
  refusals, 588 cap refusals and 543 stake refusals.
- Proof of change: [compare.rs](compare.rs) runs against the release archive
  and Cargo's selected staking dependency. [verify.py](verify.py) verifies
  the digest, decodes the FDEs, evaluates both helpers directly and follows
  the gate through the real lookups. It checks the combined first words
  and the live balance returned to the caller whenever reached.
- Runtime logs: [validation.txt](validation.txt) includes the exchange tests,
  Clippy, node integration check and earlier transition replay. An intermediate
  dependency conflict cleared after concurrent changes to action-dispatch.
  Only the independent reconstruction runs natively.

Run `python3 -B research/work-items/RE-010-node115-exchange-stake-inputs/verify.py`
from the root with Python 3.14, rustc 1.95.0 and cached dependencies. Raw
streams are saved to `work/exchange115/stake-input-{inputs,target,rust}.txt`.
Target rows repeat each Rust input in layout order. Check the packet with
`sha256sum -c MANIFEST.sha256` in this directory.

## Limits

The replay uses compact entries with contiguous or wrapped inner delegation
deques and single-key tree leaves for outer stake and link lookups. Subaccount
and volume index maps are empty or singleton, with up to three children and
five DEXs. Default volume records are initialized to zero. The category
fixtures have no existing requirements so the extra selector determines
the required amount. The [transition packet](../RE-010-node115-exchange-transitions/)
varies category state separately. Empty token iteration, allocation,
deallocation, error handling at 0x29ec3c0, reporting and address comparison
use contracts. The visited counts in the records distinguish reached code
from full disassembly. Hashed multi-entry lookup, inner delegation trees,
nonzero EDX mode, log effects, unwinding and full compiled identity remain
open. No byte window or milestone is claimed here.

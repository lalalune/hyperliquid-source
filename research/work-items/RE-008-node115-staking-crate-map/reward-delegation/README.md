# RE-008 #3928 | Can a reward restore validator eligibility?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Staking base 6125bf5b781004a51180e17b98d2c182ac8f2b81, replayed at
d39da64756c7b1405ebca63d0efa3fc9fc99e51b with the same base crate.
Independent Rust in src/node115-staking/src/rewards.rs and tests/reward_delegation.rs.
The profile path already landed in a22d592a8bef1724c7ea582d80e26f666a9429db.

## Static observations

[offline.log](offline.log) records selected ELF VAs and bytes within unwind
ranges. The .text file offset is VA minus 0x1000.

* 0x422b256 and 0x422b648 use stride 56, amount at 0, two 20-byte
  addresses at 8 and 28, and byte 0 or 1 at 48. 0x422bd14 passes
  the vector to 0x3c37ae0. Empty input, end and byte 2 stop iteration.
* 0x3c37be4..0x3c37bef forms a local key from the first address and
  low bit. The ring lookup at 0x3c37d82 compares 20 bytes via memcmp
  and breaks ties on byte 20. Vacant and occupied arms converge at
  0x3c3814e. 0x3f1750e initializes a vacant value to zero.
  0x3c3816c adds the amount saved at stack +0xd8. On carry the
  returning diagnostic path selects UINT64_MAX at 0x3c3829f. The store
  at 0x3c38175 precedes delegation. 0x3c382c1 returns the local map.
* Input at stack +0x60 has mode 2, byte +8 set to 1, original amount
  at +16, time at +24, first address at +36, second at +56 and chain
  at +76. 0x3c381ef through 0x64e7e70 reaches 0x3c34fd0. The second
  address selects the validator. 0x3c35189 bypasses profile +80.
  Runtime +24 still gives 0x10c at 0x3c355d7. Success 0x1a2 and
  the returning error handler at 0x3c38274 both reach 0x3c37b80.
* For an unprotected profiled owner the unsigned below branch at
  0x3d5d8c2 skips the row. Equality qualifies. The self-withdrawal
  store at 0x3c3586f sets runtime +24. Registration initializes it
  clear at 0x3c3d9d7. See [registration](../live-registration/README.md)
  and [no-lockup](../no-lockup-validator/README.md).

## Evidence

Change types: non-ui

Proof of change: With profile disabled and runtime clear the new loop
takes self stake from 4 to 5 and restores selection at minimum 5.
Withdrawal back to 4 sets the runtime block. The next reward remains
liquid, still contributes to the returned total and does not prevent
delegation to another validator. This distinguishes aggregate amounts
from successful stake writes. A separate test covers saturation and
key separation under refusal.

Test results: After make index fde-index run
`bash research/work-items/RE-008-node115-staking-crate-map/reward-delegation/replay.sh`
at repository root. Two focused tests and 114 total staking tests passed
on stable 1.97.1. Eight changed displacements were rejected in memory.
Stable rustfmt checks the new test cleanly and reports three pre-existing
differences in rewards.rs outside the additions.

Runtime logs: [before.log](before.log) is the focused command with just
the new test on the base, showing missing API errors. [mutation.log](mutation.log)
uses the same command with no_lockup changed to false in delegate_rewards.
The equality assertion fails. Logs omit build chatter. [offline.log](offline.log)
records the restored positive run, versions and hashes.

## Limits

Decoded canonical rows before the terminator, supplied balances and history,
valid maps and returning diagnostics. The flag's business name, upstream
row construction and balance credits, diagnostics, hybrid layout, other
runtime writers and downstream publication remain open. No captured execution,
compiled comparison, masks or gate claim. Next trace which payouts populate
each row kind and the balance available at 0x422bd14.

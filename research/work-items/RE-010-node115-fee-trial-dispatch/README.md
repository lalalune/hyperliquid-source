# RE-010 · StartFeeTrial from central admission to the active settings

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`. Independent MIT Rust.
Scope covers src/action-dispatch/src/{lib,accounts,selection,sub_accounts,fees}.rs
and tests/handler_admission{,/fees}.rs. This connects the original account
argument and the sub-account indexes to live fee state. Prior observations
and test inputs come from RE-010-start-fee-trial-115 and
RE-008-node115-fee-trial-source. The latter's short decimal API has an
unsupported-string boundary. The dispatch implementation uses the decimal
and floating fallback already consumed by the other live handlers.

## Measured path

1. Cell 55 at 0x609f00 selects 0x2bdb060. Tag 0xbd dispatches the
   payload at action +8 to 0x2c15220. The wrapper keeps the original
   address in r12 across key resolution, the frozen check and the
   approvals check. It copies that key at 0x2c154ff for 0x2385530.
2. 0x2385543 rejects mode +0xb9a equal to 3 with 0x91. 0x238556b
   consults the +0x3ca0 reverse index, with a one-key SIMD comparison
   and a hashed path. Membership rejects with 0xea even with an admission
   override. The child vector comes from +0x3c58 through 0x4716880.
   The call at 0x2385647 via 0x64e50b8 sends exchange +0x7d8, the
   original key, the 12-byte clock, the payload and the child row to
   0x3c18390. Success word 0x1a2 becomes reply tag 14.
3. All-ff and all-fe addresses use zero values. An active custom record
   supplies four doubles at +8, level at +0x28, the optional end date
   at +0x70 and the factor at +0x78. Otherwise default rates are the
   four doubles at tracker +0x68, with level zero and factor one.
   0x3c18480 and 0x3c1861c reject a nonzero disabled byte or an
   existing trial with 0x149 + 4 times the disabled byte.
4. 0x36a5540 processes **action** string headers at +0x20, +8, +0x50
   and +0x38, in that order. Each size must be below 101 before that
   field's decimal conversion. 0x43099f0 calls 0x5c44210, then on
   fallback 0x16876b0 and 0x5c43c60. 0x5c44b40 supplies binary64.
   The last field goes through 0x421e4e0. The projected statuses
   include 0x158 for length, 0xb0 for parse failure and 0xaf for a
   missing conversion result.
5. 0x3c1854d compares lanes 0, 2, 1, 3 in the 48-byte templates.
   An exact first pair permits the +0x20 secondary table to match
   both remaining lanes against the same second double. Failure is
   0x14a. A last-trial date at user +0xc0 is read without mutation.
   0x3c186bb adds 90 days. Equality permits a trial. A later cutoff
   gives 0x14c. The 14-day end calculation precedes the benefit test.
6. The +0x38 discount vector stops at the first threshold strictly
   greater than the level. Only positive requested values receive the
   factor 1 minus discount. A positive improvement in at least one
   lane is required, otherwise 0x14b. 0x3c187fd and 0x3c18823 retain
   the lower value in each lane, choosing the adjusted lane on ties
   and restoring the original on unordered adjusted values.
7. 0x3c18865 selects the address at +0x18 in each 64-byte child,
   retaining duplicates. 0x3c189bd selects the caller last.
   Both paths store the same active rates, level, unadjusted request
   at +0x30, original rates at +0x50, end date and original factor.
   The Rust handlers for arms 6 and 55 use the same settings map.

## Reproduction

```sh
e=research/work-items/RE-010-node115-fee-trial-dispatch
python3 -B "$e/verify.py"
python3 -B research/work-items/RE-008-node115-fee-trial-source/verify.py
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --lib --test handler_admission fees::
(cd "$e" && sha256sum -c MANIFEST.sha256)
```

Python 3.14.10, Capstone 5.0.7, Rust 1.95.0. The verification script pins
the target and both existing TSVs by SHA-256. It decodes 31 whole FDEs,
checking 2,373 individual sites and rejecting their respective mutations.
One switch, 12 slot and four constant corruptions are rejected. No masks.
The prior independent verifier also passed. The dispatch tests replay
4,500 reference states including calendar limits, special keys, aliasing
and duplicate child rows. They compare statuses, all active rate bits,
level, factor, present trial data, date and last-trial entries. Another
16,000 conversions agree with the prior decimal bits. Separate cases
exercise original-key precedence, fallback notation, field error order,
child inheritance, the cooldown boundary and active rejection.

## Limits

The fixtures are independent source references for the measured semantics.
No captured executable ran. The test corpus does not exhaust the longer
decimal and floating fallback syntax. Valid decoded strings, well-formed
indexes, representable clock and last-trial dates, and successful allocation
are premises. Date overflow records the panic boundary. Full error payload
bytes, unused fields, map representation, and downstream trial expiry are
outside this comparison. No new byte window or milestone claimed.

Offline validation passed strict Clippy, 207 dispatch tests per profile,
six fee trial, 12 vault, eight shared, 66 wire, 85 exchange and ten local
node integration cases. The date crate also built with zero standalone
tests. Logs abbreviate local paths.


# RE-007 #3920 · Which signed spot deployments can change DEX collateral?

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `40f329ca2ad8ed0e4ccdc754648acb81fec17af8`.
This part of the DEX registry work joins three spot deployment arms to the
quote-token maps consulted during DEX registration. The relevant components
are `hl-node`, `action-dispatch`, `assets` and `exchange`.

## Integrated implementation

The original three-arm experiment below and its mutation log refer to
source 5e379a6f. The [signed block integration](../RE-007-i3920-node-deployment/README.md)
adds arm 9, SetDeployerTradingFeeShare. It supplies the fee change needed
before quote enablement on the newly listed token. The current source
is a8c18ba4d343de2cc4de68e0c105044fe68326e07b603ffd25b63bbfd79bcb6d.
Its ten module tests passed on Linux. They select 96 of the 384 encodings
and reject all 384 with a trailing byte. The [integrated log](../RE-007-i3920-node-deployment/offline.log)
covers both modules and the block path. The original [metrics](metrics.json)
and [negative results](mutations.log) retain their original denominators.

## Initial three-arm experiment

[spot_deployment.rs](../../../src/hl-node/src/spot_deployment.rs) handles
`registerSpot`, `enableQuoteToken` and `disableQuoteToken` after signer and
nonce admission. They share the account, spot balances, market listings, books, selected
validator epoch and quote maps with the rest of the local ledger. The
caller supplies the account class, the two class gates and the stake check.
A concrete refusal returns its u16 tag. Missing inputs and unresolved side
effects return an outer error so the caller can discard the block.

## Observations from the target

[static.log](static.log) records ELF virtual addresses. File offsets are
VA minus 0x1000 in `.text` and equal to VA in `.rodata`. For the 36 selected
ranges [static.py](static.py) checks the CIE references and reads the
PC-relative starts and sizes from `.eh_frame`. It hashes the complete ranges,
decodes from each FDE start and prints selected instructions with bytes.
The 14 relative table entries use signed little-endian i32 offsets from
their respective table bases. The 19 indirect slots are ELF RELATIVE
relocations. Static observations here describe the central layout.

### Dispatch and account selection

* Action tag 0xa1 selects index 27. The known-user byte is 3 at
  `0x79dd60[27]` and `0x79b6e0[27]` goes to the return of weight 1.
  The [wire records](../RE-005-node115-spot-deploy/README.md) include
  compact and named encodings across all 16 variants.
* `0x609f00[27]` enters 0x2bdaa68, passing the payload at action +8
  to 0x2c0e9a0. Its [wrapper](../action-dispatch-prior-key-wrapper-115/README.md)
  takes the override at 0x2c0e9c7, else a +0x3ca0 alias or the original key.
  The +0xb78 set is checked for both original and effective addresses.
  Either hit refuses with 0x120 at 0x2c0ebfd. The two checks at
  0x2c0ec36 and 0x2c0ec6d receive an empty selection. The call at
  0x2c0eca7 passes the original address to 0x2948700.
* In the MultiSig path 0x2c12690 also reaches the set check because
  `0x79afb0[27]` returns zero. The selector at `0x60a080[27]` returns an
  empty set. Only after both checks does 0x2c129f7 enter 0x2bdbaa0.
  Its `0x60a360[27]` arm calls the same handler at 0x2bdbe88.
* The [handler gate](../RE-004-i3908-spot-deploy-admission/README.md)
  reads exchange +0x42ac first (0x108). For arms 14 and 15, `0x60aeac` and
  `0x60ae6c` select the token at payload +8. Missing token gives 0xfa.
  The signer lookup at 0x2c589d8 uses +0x3f08. A selected validator
  signer or the zero address matches an absent deployer. Other addresses
  must match the token row's +0x142/+0x143 option (0xef on mismatch).
  The +0x3c account byte admits classes 0 through 2, class 4 with +0x7b8
  equal to one, and the rest with +0x7b9 nonzero (0x185). Fixed or
  linked outcome tokens give 0x191. This class byte is distinct from the
  signer admission byte. Table `0x5fe5f4` leads to the calls at 0x29489a2
  and 0x2948bb4. Both require 0x1a2 for success.

### Register a spot pair

Arm 4 follows a different admission order. Table `0x60aeac[4]` goes to
0x2c58ada, which returns 0x1a2 without testing a deployer. The class
check runs first after the switch. Table `0x60ae6c[4]` goes to 0x2c57c91.
The call to 0x2358cb0 checks both token indices before outcome lookup
on either token. An out-of-range index gives 0xfa, even if the base
is zero. A classified base or quote gives 0x191.

At `0x5fe5f4[4]`, 0x29489dd advances the payload pointer by eight.
0x29489ef calls the [pair guard](../RE-010-node115-dispatch-spot-pairs/README.md).
It rejects a USDC base and passes price 1.0 to 0x2c53850. The result
at 0x2948a04 has byte 9 and the new index. The local block handler
retains the listing and returns success or the rejection tag. It does
not construct the native receipt.

* 0x2c53890 tests the base token's listed-pair count. With no listing,
  0x2c53948 checks the selected validator signer and the same absent
  deployer convention as above. A mismatch gives 0xef. No bid is needed.
* An existing listing instead reaches 0x2c4e2c0 with the auction at
  +0x3a80. A nonzero payer needs an open auction and enough balance
  after holds. 0x2c4e326 returns 0x190 for an absent auction and
  0x2c4e3c4 selects 0x18f when the hold would exceed the total.
* 0x2c53b11 calls 0x3c484f0. The quote status must exist and differ
  from 1. Comparisons at 0x3c486d0 check both orientations. An initial
  pair must use base ID 1 named PURR. Only the base listing grows.
  0x2c53b80 uses quote wei decimals minus base size decimals. Invalid
  price takes the listing back at 0x2c53e05. Success appends the new
  book, with price at +0x108 and index at +0x110.
* The paid path reserves after the book append. A late failure at
  0x2c54085 retains the pair. An accepted bid marks +0x3a80 and +0x3a88,
  debits at 0x2c53f19 and increases the +0x5b0 fee map. The local call
  reuses [pair registration](../RE-004-i3908-spot-pair-registration/README.md)
  and its [transfer](../RE-007-i3920-register-asset-transfer/README.md).
  No native-pair reserve is seeded on this arm.

### Enable and stake

The HYPE name and existing native option are checked at 0x2c51f41.
0x2c52d4c reads the native index at +0x88 and rejects an absent +0x80
option with 0x10a. The [enable arm](../RE-004-i3908-quote-token-enable-arm/README.md)
picks the first listed USDC pair. Calls 0x2c52e5a and 0x2c52ed8 repeat
the [stake selector](../RE-010-node115-exchange-spot-stake/README.md)
at 0x2c58e60 and 0x2c58ee4. Each distinct eligible quote ID belongs to
the token deployer. ID zero, Testnet IDs up through 0x56e and USDT0
are excluded. After removal of this ID, a nonempty set refuses. At
0x2c52f3f the extra requirement is `3 * removed + 1`, hence one new
spot quote unit or no additional unit for an existing ID.

0x2c52f94 reads both sides. Slot 0x64e4e90 routes ordinary prices
through 0x3c11862 to 0x38d2790, including the stored +0x108 price.
The price divided by its decimal scale must be in the inclusive 20%
band around one. The signed caller clears the override at 0x294899f.
The [writer](../RE-004-i3908-quote-token-status/README.md) receives
12 bytes from +0x60 and retains the first timestamp at +0x358.
The status byte map is at +0x378. Disabling leaves that timestamp
intact. The stake scan counts a disabled token through its deadline
of 15,811,200 seconds after that timestamp, including equality.

The quote write at 0x2c5314b precedes the native pair lookup at
0x2c53168. A missing pair reaches [registration](../RE-004-i3908-spot-pair-registration/README.md)
at 0x2c533d7 with a zero sender. A rejected registration leaves the
quote write in place. On success the [reserve copy](../RE-004-i3908-quote-token-post-enable/README.md)
uses slots 0x64e7cd8 and 0x64e6b48, then 0x3ce39d0.

### Disable and cancellations

0x2c53550 rejects token zero with 0x101 and a missing or exactly-one
status with 0xee. It writes status 1 at 0x2c5367f, then 0x235feb0
collects every pair whose second word equals the token. The loop at
0x2c536f0 processes pair indices individually.

1. 0x2c5370b passes +0x4038 and the pair index to 0x3ce6d20. The
   compact path searches at 0x3ce6d6e and decrements length on a hit at
   0x3ce6e44. This removes the reserve for each matching pair.
2. 0x2c53754 passes the 0x120-byte book at +0x3ae0 to 0x23e8450.
   It visits the book's +0xe8 owners. At 0x23e87d9 it sets edx to 1,
   r9d to 12 and calls 0x23e3680. The per-owner loop calls 0x23d0600
   for IDs at 0x23e3a83. Even after an empty ID iteration the saved
   edx byte selects [user removal](../RE-006-user-remove-4ddf270/README.md)
   at 0x23e3ac8 via 0x2dcc500. The compact path decrements length at
   0x2dcc874. A live order would also reach counter maintenance and
   [hold release](../RE-010-node115-exchange-spot-removal/README.md)
   at 0x23d23fe and 0x23d2490.
3. 0x2c53769 processes +0x3ce8 with the same pair index. Its map at
   +0x38, queue at +0 and 112-byte user entries agree with
   [spot TWAP storage](../../../src/hl-node/src/checkpoint_root/spot_twap.rs).
   0x2d3265b and 0x2d329a5 both call 0x2d32af0. The latter follows
   the pair comparison at 0x2d328a7. 0x2d32a5a requeues preserved entries.
   The immediate loop shows no independent trigger-store sweep.
   The ordinary spot order validator excludes trigger orders.
4. 0x2c5378b consumes deferred events. The zero-length branch at
   0x241a426 skips the event loop. After the final pair, 0x2c537bc
   writes 0x1a2.

## Interpretation and boundaries

The adapter composes the linked #115 models. Token names and decimals
come from the spot ledger. The extra market input supplies listings,
owners, outcome membership, starting prices, the switch and reserves.
Pair books are indexed by external asset number 10,000 + ordinary pair
index. A pair without a live book has empty sides and its recorded
starting price. State checks require a unique native token, complete
base-token listings and consistent book indices. The local ledger section
round-trips float bits and calendar triples. Its encoding serves the
reconstructed ledger only.

For an order-free book with no unresolved TWAP, the model clears the
remembered owners and preserves last price and settings. Affected
outcome books, resting orders and residual client IDs require more state.
A stored TWAP also blocks a sweep because the local tracker lacks a
reliable asset association. These cases are detected before publishing
any reserve, owner or status change. This is a restriction on supported
input, separate from a native action refusal. The tests also cover no
affected pairs and rollback on a later unsupported pair.

Missing market, quote, validator or stake data causes an outer error.
An absent epoch in a known validator store is a lookup miss. Native
indexed-price inputs and leap seconds outside the local registration
clock remain unsupported. This packet does not establish end-to-end
signature acceptance, native checkpoint decoding, receipt payloads,
allocator or panic behavior, or the 13 other spot deployment arms.

## Reproduce

Use the repository root and the digest above. Static work used Python
3.12.14, Capstone 5.0.7, pyelftools 0.33 and GNU objdump 2.47.20260726
for exploratory disassembly. The following reads the ELF as data.

```sh
p=research/work-items/RE-007-i3920-spot-collateral
make fde-index
python3 -B "$p/static.py" | cmp "$p/static.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) records Linux x86-64 offline Rust test output
and input hashes. It includes the baseline, an isolated build of the
baseline with this module declared after `pub mod spot_deploy;` in
`src/hl-node/src/lib.rs`, and the final restored-source run. The
isolated run omits the coordinated block, engine and ledger edits.
The tests use the existing locked Cargo graph and cached dependencies.

```sh
export CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
export CARGO_TARGET_DIR="$PWD/target"
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --lib spot_deploy
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --lib -- spot_deploy quote_tokens spot_pairs
```

The nine new tests exercise 384 encodings from 192 existing action
records. Exactly 72 encodings select these three arms. Appending a byte
rejects all 384. The remaining checks cover gate order, the selected
epoch, the stake threshold, the inclusive cooldown and the next
nanosecond, distinct quote and pair keys, errors on either side of
the quote write, unsupported state, ledger truncation and reserve bits.
The supplied arm 4 records all contain a boundary token index. Valid
registration transitions use decoded requests. They cover first-listing
owner exclusivity, exact funding after holds, an unrelated payer, a closed
auction, duplicates in both directions and the distinction between pair
registration and seeding reserves.

[mutations.log](mutations.log) lists the twelve source substitutions and
the exact command for each. Apply one substitution at a time in a
disposable copy of the source identified in [offline.log](offline.log).
Restore the original before the next substitution. All twelve runs
compiled and failed their selected assertion. The restored source
passed all 14 selected tests, including five existing tests.
[metrics.json](metrics.json) gives the denominators. No captured node
code was executed during this work.

No new object comparison, two-build identity, normalized or raw byte
match, relocation mask, helper closure or progress gate is claimed.
The FDE counts describe static inspection only. The next question is
how to carry the user counters, released holds and ordered event records
from 0x23d0600 and 0x2d32af0 into a live cancellation sweep.

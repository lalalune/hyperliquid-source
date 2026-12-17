# RE-010 · Arm 13 settlement after both margin tests

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`. MIT. Static evidence
and independently authored Rust. The question is which live writes the
next child sees after 0x447bfde. Files are src/action-dispatch/src/vault/
netting.rs and netting/settlement.rs, tests/handler_admission/vault/netting.rs,
the returning-cost method and tests in src/node115-quantity-notification,
the direct Cargo dependency and the three affected lockfiles. The existing
position and margin comparison is in RE-010-node115-child-netting.

## Two ordered writes per ordinary side

The central cell for 13 leads through 0x2c07730, 0x273f660, 0x2bde720
and 0x447adf0. The call at 0x447bfde resolves via 0x64e5ab0 to
0x44859a0. The 0x120-byte sides at offsets zero and 0x120 carry
20-byte users at +0xf8. Price, asset, size, notional and later-child
index are at +0x240, +0x248, +0x250, +0x258 and +0x274.

* 0x4485b4d and 0x4485bf0 select 0x421a520. Its eight comparisons
  agree with node115_quantity_source::SPECIAL. A hit bypasses the
  fee call for that user, sets the pair flag at stack +0x60, and
  still runs the position update.
* 0x4485d69 calls 0x3c15ba0. Its 0x88-byte output at stack +0x2a0
  supplies debit and rebate at +0x60 and +0x68. Both must fit signed
  i64 before the subtraction at 0x4485dd1. 0x42020f0 selects account
  +0x48 for a zero low mode byte and position +8 otherwise. The
  signed charge saturates on overflow. This write itself calls
  0x4206f70 with identical old and new sizes.
* 0x448620f..0x44862ab separately subtracts +0x70, +8 when bit zero
  of the first word is set, and +0x40 when +0x28 differs from the
  signed minimum, from DEX +0x4a8. High-bit values stop at 0x44866df.
  The sums of +0x78 and +0x80 saturate independently. The fee record
  replaces the side's prior value at +0x30.
* 0x448637d calls 0x4472010, adding quantity on side zero and
  subtracting it on side one. At 0x44720f6 the account fold is
  recomputed after charging. The lower bound is base less the
  positive part of total less required, with saturation at 0x4472952.
  0x447255b calls 0x42040f0, which selects 0x448bc30 at 0x42043b1.
  The result tag precedes position and balance writes and the call
  to 0x4206f70. Each side completes before the next starts.

## Bookkeeping

The DEX pointers at +0xa8 and +0xf0 are passed at both call sites.
0x4206f70 changes account +0x20 by one on zero crossings with bounds
zero and UINT64_MAX. 0x3ccaf90 and 0x3f15db0 select a signed per-asset
total. Old magnitude is subtracted and new magnitude added with two
separate saturations. The signed minimum stops the corresponding step.
On a quantity change, 0x4207061 calls 0x4483500. Its old cost uses
the secondary row's own quantity. It writes the new quantity at +0x28,
adds new cost to outer +0x48 and then subtracts old cost. Both steps
saturate on a returning diagnostic. The prior quantity-notification
crate already calculates this cost and retains its stop-before-diagnostic
API. The additional method covers the INT64_MIN continuation. With the
doubled magnitude saturated to UINT64_MAX the residual budget can only
underflow or be zero. The nonpositive side's base wins in either case.

0x42023c0 and 0x4204469 call 0x44831a0 for a missing, previously zero,
or changed divisor. This uses the same row but **subtracts old cost
before adding new**. 0x4472574..0x4472613 computes the checked change
in absolute size times price, then updates DEX +0x380 by asset only
when +0x378 is the signed minimum. At 0x4472801 and 0x4472a09 crossing
zero in the account count updates the +0x110 user tree. The later
margin reports at 0x44729ef reach the same success word at 0x4472b14.

## Pair totals

Without a special user and with zero combined fee, 0x4486524 adds
notional to +0x4e8 with unsigned saturation. 0x4486584 calls 0x4479590.
For a named DEX, nonnegative parts pay the first part to the resolved
+0x4a0 recipient (+0x99 selects +0x9a over +0x70) and the second to
the all-fe address. A negative part routes their combined amount
to all-fe. Otherwise the ordinary destination list at +0x48 applies
each rate to the original sum, paying the remainder to +0x98.
0x4477b45 writes each base, including zero shares. At 0x44798e5
the original combined amount is multiplied by +0x4e0, nonfinite
values become zero, and the truncated signed result is clamped to
±0x147ae147ae147ae before the saturating add at fee context +0x178.

## Evidence and limits

From the repository root run

```sh
e=research/work-items/RE-010-node115-netting-settlement
python3 -B "$e/verify.py"
python3 -B research/work-items/RE-010-node115-child-netting/compare.py
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --lib --test handler_admission netting
cargo test --offline --locked --manifest-path src/node115-quantity-notification/Cargo.toml
(cd "$e" && sha256sum -c MANIFEST.sha256)
```

Python 3.14.10, Capstone 5.0.7, rustc 1.95.0. The verifier authenticates
the artifact, decodes 43 complete FDEs and checks 3,684 selected sites
including rejected per-instruction mutations, one cell, 12 relocation
bindings and 21 constants. No masks. The 10,144-case comparison covers
the inner position update only. The settlement tests exercise the
ordered writes, divergent secondary quantities, charge boundaries,
named and ordinary recipients, and every special key.

Assume valid ordered collections, nonzero secondary divisors, a
consistent DEX and clock, and returning arithmetic diagnostics. Supply
the original active set, counts if they differ from nonzero positions,
market defaults, secondary groups, price, recipient and routes.
The fee record here is a projection of the values consumed in settlement.
The fee computation, downstream event sinks, extra report payloads,
native allocation, panic behavior and physical map layouts are outside
this packet. No captured executable ran. No byte identity or milestone
claim.

Strict Clippy and 14 focused tests passed. The wider offline runs passed
203 dispatch tests per profile, 12 vaults, 9 quantity-source, 11 quantity
notification, 11 clearinghouse, 8 shared, 66 wire, 85 exchange and 10
local reconstructed-node integration tests. Logs abbreviate local paths.


# RE-006 #3915 · Orderbook trigger, notional and price precedence

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base e71b9f4664d60f66be72f95939c1a92d82c5dbf6. Independent Rust
in src/node115-order-group-admission/src/conversion.rs. Prior leads include
RE-004-i3908-spot-meta-and-px-diff/metadata-ticks and the exchange-perp-orders
packet. Adjacent mark-selector and notional-images establish the inputs.

## Evidence

Change types: non-ui

Proof of change: Previously trigger dispatch returned a mark without
checks. Converted::validate_prices now continues both variants through
0x517bea6 or produces the rejection image. It takes the same scaled
row and market as price_route. The call to 0x5a00e70 remains a closure.
External asset encoding is shared with lookup after checking both pairs
of cutoff immediates and the addition in this caller.

Observations in ELF VAs, text offset VA minus 4096. Replay disassembles
the full tick and notional FDEs and selected ranges of 0x517b760.

* 0x517bc6a and 0x517be27 permit equality at 10^15. Direct calls at
  0x517bc84 and 0x517be41 both reach 0x5a01110. Each caller tests
  unsigned remainder, using 32-bit division when both operands fit.
  The metadata byte is at +29 in 32-byte rows. For validated decimals
  0 through 6 the cap is 10^(6-decimals), also size_step/100.
  Replay uses immediate thresholds up to 10^10 where the tick reaches
  the largest possible cap. Rust uses the decimal digit count.
* A trigger failure precedes size testing and stores 0xc8, external
  asset at +4 and 2^63+9 at +8. A zero-lot order skips notional and
  adjustment. Otherwise 0x517bd3c tests bit zero of the shifted byte
  originating at row +8. The call at 0x517bd5d receives the market,
  asset, side XOR 1, trigger and binary64 0.1 at rodata VA 0x4593e0.
  Its result can raise the basis while upper uses the maximum of mark,
  price and trigger. Trigger weight is 10.
* 0x517be17 forwards helper failure before testing the order price.
  A price grid failure instead writes the caller destination with
  reason 2^63. Continuation preserves the reused slot and reference
  (trigger or mark). These business names are inferred.

Test results: From repository root run
`bash research/work-items/RE-010-node115-order-group-admission/price-sequence/check.sh`.
17 tests per debug and release profile, Clippy and 19872 static cases
per profile (2921184 bytes equal including callback traces, reference
and images). Eight altered conditions, arguments or constants detected.
The integration test starts from raw input. The larger matrix injects
scaled values directly including probes beyond reachable wire values.

Runtime logs: [offline.log](offline.log) includes raw bytes, tool
versions, FDEs, source and artifact hashes. Only reconstructed code ran.
No dependency changes, compiled byte identity, normalization, window or
gate. Metadata validity, stable market and initialized buffers assumed.
The adjusted-price helper body, market lookup internals and later gates
remain outside this result. Next recover the activation tuple and
counter at 0x55ff970 and the rejection stores following 0x517beb5.

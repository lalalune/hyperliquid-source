# RE-006 #3915 · Orderbook notional call, tier access and result bytes

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base a1cd65a49ef9c4cc47c015899e76712bfc93f22b. Independent Rust in
src/node115-order-group-admission/src/conversion.rs. Prior business
interpretation in RE-010-node115-exchange-perp-orders and the separate
exchange model. Here the question is how the mark-selector arguments
reach the limit lookup and which initialized bytes survive each exit.

## Evidence

Change types: non-ui

Proof of change: Previously PriceCheck ended at a request. Its notional
method now models the entire ordinary result path of 0x5b00f70 with
a bound market lookup. TierRows::limit reads synthetic physical storage.
The new integration test passes a client-ID slot through a limit route
and checks the resulting 112 bytes.

Observations in ELF VAs (text offset VA minus 4096, rodata offset VA).
The replay records both complete helper FDEs and selected caller blocks.

* 0x517be0b calls 0x5b00f70. A non-0x1a2 result reaches 0x517bf81
  and copies seven vectors. The first unsigned product (+24 times +0)
  rejects overflow or a value above 0x1999999999999999 with word 0x6d
  before any lookup. The second (+24 times +8) retains overflow across
  the call. The user argument is a leading 1 then 20 bytes, followed
  in registers by asset and weight. Slot 0x64e4e88 resolves to 0x3d19870.
* 0x3d19895 and 0x3d198f2 resolve through RELATIVE records to
  0x421a520 and 0x3c43150. Their predicate and metadata outputs remain
  inputs. The high-bit-only sentinel selects the leftmost tree descent
  (+456 first child, +450 word count, +24 byte). The other path checks
  +24 length and subtracts capacity once if head >= capacity, then
  indexes 40-byte rows at +32. Empty uses the smallest limit.
  The byte selects four ranges split at 10, 20 and 25. Data at
  0x7bbf40..0x7bbf70 and the immediate at 0x3d19a05 set the limits.
  The Boolean predicate triples the limit when true. Weight multiplication
  saturates. Rust takes the already reached leaf or valid ring storage.
* Second product overflow, exceeding 2^63−2 or exceeding the cap gives
  0x6c plus binary64 at +8. The static oracle interleaves two dwords
  with 0x451210, subtracts the biases at 0x450170, sums and divides
  by 0x4599a0. Success only overwrites the status. Tests assume default
  floating-point rounding. User, limit and tier labels remain inferred.

Test results: Run from root
`bash research/work-items/RE-010-node115-order-group-admission/notional-images/check.sh`.
16 tests per debug and release profile, Clippy, 28728 static cases per
profile (4510296 bytes equal including lookup trace), eight detected
mutations. All tier bytes, asymmetric empty and populated buffers,
wrapped and direct indices, equality and overflow are covered. Arbitrary
cap, weight and product probes include unreachable combinations to isolate
the helper independently of upstream constraints.

Runtime logs: [offline.log](offline.log) records commands' output,
toolchain, source and input hashes, raw bytes, relocation rows and
counts. Only reconstructed code ran. No dependencies changed. No compiled
identity, masks, window or gate proposed. Tree traversal, predicate body,
metadata lookup and panic paths remain external. Next connect trigger
tick rejection and the subsequent limit-price check to these results.

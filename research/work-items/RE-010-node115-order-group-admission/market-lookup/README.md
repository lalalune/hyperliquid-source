# RE-006 #3915 · Orderbook market lookup and rejection payload

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 49385fb1e61425de4bca7903170b8adf2021e751. Independent Rust
in src/node115-order-group-admission/src/conversion.rs. The adjacent
lookup-client-id packet establishes the consumer. The exchange-perp-orders
packet supplies domain labels, which remain inferences.

## Evidence

Change types: non-ui

Proof of change: Previously the caller had to supply a complete lookup
result. Converted::lookup now produces it from scaled lots and asset,
the flag at +54, logical sets, market fields, a lazily queried account
word and two initialized scratch regions. The test driver connects
scale, lookup and after_lookup. No dependency changes.

Observations from [offline.log](offline.log), ELF VAs, text file offsets
equal VA minus 4096. The 0x517bb28 call takes the quotient in R8, flag in
R9B, internal ID in RCX, 20 copied bytes via RDX and output via RDI.
Full FDE 0x5aed4a0..0x5aed6ca is disassembled.

* Zero lots and clear flag give 0x62 first. The unsigned key search
  at market +0x4c8 uses length +0x62 and edges +0x68 and gives 0x75
  on equality. Overflow in zero minus [+0x378] skips both account tests.
* The indirect call at 0x5aed59a resolves through RELATIVE 0x64e5a90
  to 0x4488820. The two account paths test a dword at 0x44888c7 or
  0x448890c. Absence selects the validated local default byte at +28
  with stride 32. Zero selects reason 2^63+22 for mode zero or
  2^63+21 for mode one with clear flag. Other paths return 2^63+27.
  Mode comes from the stack argument's +0x1709.
* 0x448897c writes eight bytes. On error 0x5aed690 copies two vectors
  to +8 and +24, including 24 opaque bytes. It writes 0xc8 at +0 and
  the external ID at +4. The first Rust candidate used 99,999,999 as
  the internal cutoff. [counterexample.log](counterexample.log) retains
  its failure at 99,900,000 with the expanded matrix. The unsigned
  0x5aed688 immediate 0x5f45a5f permits at most 99,899,999 before adding
  100,000. Larger keys encode all ones. These are helper probes without
  a claim that every key can pass upstream metadata validation.
* On inner success, count +0x120 below limit +0x498 skips the second
  search. Otherwise the tree at +0x110 uses length +0xe6 and edges +0xe8,
  comparing 20 bytes through memcmp slot 0x64dfb50. A miss gives 0x177.
  All single-word results preserve bytes [2,112).

Test results: From repository root run
`bash research/work-items/RE-010-node115-order-group-admission/market-lookup/check.sh`.
14 tests pass per debug and release build, plus Clippy. Static replay
extracts operands, branches, reason arithmetic and store widths. The
82,944 cases per profile compare account lookup occurrence, continuation,
helper and caller images, all 18,745,344 bytes equal. Ten mutated
immediates or displacements produce mismatches. To reproduce the initial
failure use the same matrix with the upper Rust bound changed to 99_999_999.

Runtime logs: [offline.log](offline.log) includes compiler and decoder
versions, raw instructions, relocations, counts, redacted paths and
appended sha256sum for both changed Rust files, Cargo.lock and target.

## Limits

Only reconstructed Rust ran. Membership is abstracted in static replay
and represented with standard ordered sets in Rust. Valid layouts and
consistent lengths are assumed. Account storage, initialization, cold
failures, allocator and stack history remain outside scope. No compiled
identity, normalization, registration or gate. Next resolve how the
0x5aed7f0 call and mark row feed the limit selector and trigger checks.

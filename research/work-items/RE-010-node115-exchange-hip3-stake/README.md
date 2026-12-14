# RE-010 HIP-3 stake guard at 0x2c4fa30

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which inputs skip the stake gate in arm 3 of the dispatcher at 0x2c47660?
This packet covers the guard, `src/exchange/src/stake_requirement.rs`,
`src/exchange/tests/stake_gate.rs` and one entry in the byte registry.

## Caller and result

The table at 0x60a848 sends index 3 to 0x2c48f3c. The byte at action +1
is retained in BL. After a 0x1a2 result from 0x2c4faf0, the branch at
0x2c48f95 takes a zero flag to 0x2c4aa24. The other path calls 0x2bf2c70.
At 0x2c4aa37 the arguments are the output area at RSP+0xf0, owner in R14,
and the address at RSP+0x2bc. One construction of those 20 bytes at
0x2c48739..0x2c48791 copies a field at +0x70. The caller continues to
0x2bee530 only on tag 0x1a2.

The complete FDE 0x2c4fa30..0x2c4faf0 tests all 20 address bytes. Zero
returns success immediately. Otherwise it passes the owner and an address
copy to [the stake gate](../RE-010-node115-exchange-stake-gate/) at
0x2c59480 with selector 4, requesting no additional unit. Both success
paths write only the two-byte tag. A refusal forwards seven 16-byte
chunks. The exchange method exposes the tag and propagates metadata
errors. The native error payload layout and the enclosing action's
authorization, lookup and mutation remain open.

## Comparison

The independent Rust ABI probe calls the exchange record implementation
through an adapter. It keeps one owner reference and the selector live
using `black_box` outside the guard. A reserved error variant supplies
the 112-byte size and alignment. The verifier checks the local ELF
relocation's referent against the adapter's FUNC bytes and resolves the
linked rel32 to 0x2c59480. Only the four PLT32 bytes at offset 91 are
excluded. The callee is compared behaviorally. Its machine code and the
probe adapter receive no identity credit.

Two builds produced identical guard bytes. The whole-address assignment
uses different instructions at offsets 61 through 76. The split 16+4
copy reproduces all 188 non-relocation bytes and 190 of 192 raw bytes.
[bindings.json](bindings.json) retains both comparisons, the target and
negative bytes. [rebuilt.hex](rebuilt.hex) contains the positive FUNC.

## Evidence

- Change types: non-ui
- Test results: 384 inputs across compact and tree storage produced 768
  matching results, 384 bypasses, 288 other successes and 96 refusals.
  The verifier covers all 45 guard instructions. Separate stub tests
  compare every output byte for zero and each single-bit address with
  three response tags. All 483 agree. All 192 single-byte perturbations
  fail binding and six semantic changes affect an argument or output.
- Proof of change: the exchange test supplies a missing quote token.
  Zero still succeeds. Each of the 20 one-byte addresses reaches the
  error. An existing role also makes a last-byte-only address fail the
  balance check when the zero address with the same role succeeds.
- Runtime logs: [validation.txt](validation.txt) records the offline
  commands and output excerpts. Reproduce at the repository root with
  `python3 -B research/work-items/RE-010-node115-exchange-hip3-stake/verify.py`
  and cached dependencies for Rust 1.95.0. The verifier regenerates
  the raw streams and objects under `work/exchange115/hip3-guard/`.

The live replay uses the gate packet's synthetic fixtures, allocator,
comparison and reporting contracts. It includes blocked account links,
all four chains, differing Aqav2 and outcome memberships and balances
around the requirement. Only the separate propagation check substitutes
a response for 0x2c59480. No captured process or chain action was run.
This guard falls outside the older selected 119 FDEs. The exchange
identity gate remains open.

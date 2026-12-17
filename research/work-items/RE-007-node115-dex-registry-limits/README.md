# RE-007 #3920 · Destination clearinghouse limits

How does the lower-half dex-registry caller at ELF VA
`0x2c03530..0x2c0379e` decide whether to return error 0x175, and which
value accompanies it? Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `03277004f0`. The new MIT probe uses the error layout and verification
pattern from [charge](../RE-007-node115-dex-registry-charge/) and the
[vote-event](../RE-007-node115-dex-registry-vote-event/) FDE reader.

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log) records two independent Rust 1.95.0 release builds, the corruption controls and both locked Cargo test runs. Static checks only. The captured executable was never run.
- Proof of change: The full FDE was absent from the base registry. One window is now relocation-qualified, zero raw-equal and zero unmatched over this one FDE. [The unlinked object body](body.bin) matches 526 of 622 bytes raw and all 526 bytes outside RELA fields. [The records](records.json) retain the raw differences, symbols, offsets, addends and destinations. The early-return version for both the kind sentinel and first threshold built to 635 bytes in exploration. Nesting the two conditions as in the committed probe avoids splitting the success epilogue.
- Runtime logs: [offline.log](offline.log) includes the digest, compiler, caller encoding and rejection of 24 masked redirects and 526 unmasked mutations. Reproduce from the root with the following commands.

```sh
p=research/work-items/RE-007-node115-dex-registry-limits
python3 "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path "$p/probe/Cargo.toml"
cargo +1.95.0 test --offline --locked --manifest-path src/dex-registry/Cargo.toml
objdump -d -Mintel --start-address=0x2c03530 --stop-address=0x2c0379e artifacts/node/115/hl-node
```

## Observations

The call at 0x2c3536b in 0x2c343b0 receives storage and length from
state +0x7c8/+0x7d0, a copied 20-byte key and an amount shifted right by
two. It checks tag 0x1a2 on return. A destination tag other than one
or an equal index with a nonzero source tag succeeds before indexing.
The missing index path unwraps 0x156 at clearinghouses.rs line 11 column
29. Each entry spans 0x510 bytes. The signed overflow test at 0x2c03594
bypasses the check for i64::MIN at +0x378.

The calls at 0x2c035dc and 0x2c03607 select the row via 0x4716be0
and obtain a word via GOT 0x64e7a70 → 0x3bebd70. The latter is the
[initial shortfall fold](../RE-007-node115-risk-available-margin/).
The default at 0x64fda80 is forced even on a hit. The conditional move
selects a non-null result. The fold runs before the first limit test.

Usage is the positive part of signed +0x4a8. The sum with the amount
is a wrapping machine add. Up to and including +0x488 the check passes.
Above that threshold a zero fold result rejects with the first remaining
capacity. A nonzero result permits the sum through +0x490 inclusive if
the amount also fits the fold result. Otherwise the payload at +8 is
the larger of the first remaining capacity and the smaller of the second
remaining capacity and the fold result. Each remaining capacity floors
at zero. The machine converts capacities as unsigned integers and the
fold result as signed, dividing each by 1,000,000 before comparing bit
patterns with the sign bit toggled. The probe preserves that ordering
even outside the inferred nonnegative domain.

## Binding and limits

The release profile uses opt-level 3, 16 CGUs, overflow checks and LTO
off. The verifier uses save-temps and a source path remap, with no operand
placement. It checks the complete STT_FUNC against the FDE, requiring
zeroes at all 24 four-byte RELA operands. It checks each direct FDE,
GOT relative relocation, unwind PLT jump slot, constant, Location and
vtable shape. The two LazyLock flag references use addend 116 for the
word at +120. All other addends are −4. The 128-byte static image and
initializer FDE are checked separately. Preparation requires no overlap
across the registry and replay requires exactly this interval.

Field names and Rust types are inferred. Lookup, initialization and the
fold are ABI stand-ins with synthetic test inputs. Their implementations,
unwinding, data placement and whole-component identity remain open.
The next lower-half question is how 0x2c343b0 constructs the two tags.

## Caller validation at 0x2c343b0

The earlier [whole registry proof](../RE-007-node115-whole-dex-registry-proof/)
bound the call site and vector pair. This follow-up resolves the units and
guard order between 0x2c350f5 and 0x2c35380. It adds
[transfer.rs](../../../src/dex-registry/src/transfer.rs) to the component
and checks both instruction ranges in the same verifier. No additional
window or identity credit. Use the same commands above and disassemble with

```sh
objdump -d -Mintel --start-address=0x2c350f5 --stop-address=0x2c35380 artifacts/node/115/hl-node
```

For the 64-bit input n in r12, the amount passed on the stack is **floor(n/100)**.
At 0x2c350f8 the first shift gives x = floor(n/4). The unsigned multiply
takes the high word of x times M = 0x28f5c28f5c28f5c3. At 0x2c3530b
r13 shifts right two more bits. Since 25M = 2^66 + 11 and x < 2^62,
the extra fraction is less than 1/25. It cannot change floor(x/25).
Separately, 0x2c35116 multiplies n modulo 2^64 by the inverse of 25.
Rotation right two gives a value below 0x28f5c28f5c28f5d exactly for
multiples of 100. In the forward direction n = 100q maps to q. In
reverse, every accepted q fits below 2^62, so rotation left gives 4q
and multiplying back by 25 yields 100q without overflow. The verifier
checks the constants and shifts, 402 boundary values and five mutations.

- On a remainder, 0x2c35167 selects only the first present PDI. Neither
  present reaches the call with no destination. Otherwise the index is
  checked inline, with the out-of-range edge to 0x2c3612a. A mode
  restriction with a non-sentinel kind yields 0x171. Token mismatch
  yields 0xfa, and even a matching token yields 0x171 here.
- On exact division, 0x2c35254 checks the source then the destination
  via 0x446b2f0. Each mode check precedes the token check. Only a
  present destination reaches predicate 0x421a680 on the copied key.
  A nonzero byte there yields 0x171. Even equal PDIs reach this test
  before the callee can bypass the limit. The GOT entries are pinned.
- The Rust projection takes valid optional indices and a boolean mode.
  The remainder path tests mode against zero and the aligned path
  against one. Values outside 0 and 1 are unmodeled. The address
  predicate is caller supplied. This covers the decision and amount
  at this call, leaving earlier request transformations, the address
  predicate body, error cleanup and later transfer effects unresolved.

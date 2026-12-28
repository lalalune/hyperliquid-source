# RE-002 #3929 · CoreWriter ownership of failed FixedBytes word conversions

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `2730dc4115d00be2e87b87d8072dd0ff08347a48`. Component
`vendored-crates`, derive_more-impl. MIT verifier.

## Evidence

Change types: non-ui

Proof of change: The earlier [reader](../RE-002-node115-sol-types-as-offset/README.md),
[packed decoder](../RE-001-abi-packed-392c7a0/README.md) and
[CoreWriter study](../RE-011-i3918-corewriter-parser-emulation/README.md)
supply starting identities. This check follows the two distinct failed-word
transfers through the caller's backward branch to the exact allocation
passed for cleanup. It tests which field survives when the header and
allocation pointer travel in separate registers. No new byte credit.

### Source boundary

Under `src/node115-l1-block-number-precompile/vendor/`,
`derive_more-impl-2.1.1/Cargo.toml` declares a host proc macro. The
derive_more 2.1.1 facade pins it and reexports Index and Deref.
For alloy-primitives 1.7.3's transparent single-field FixedBytes,
src/deref.rs selects a reference to the array and src/index.rs forwards
the index and associated Output to that field. In alloy-sol-types 1.7.3,
Word aliases B256, hence FixedBytes<32>. In utils::as_offset the array
method splits off eight bytes on this architecture, while the RangeFull
expression &word[..] supplies the entire original word on failure.
The local packed token calls take_indirection then child.take_offset.
Only these source relationships are used. The independent build's
additional decoder checks and complete error enum are outside this mapping.

### Observations and interpretation

At 0x38bf257 the decoder starts with input fields +32/+40, cursor and
depth zero. For inputs reaching the two calls, 0x392c803 passes the
base and 0x392c90f passes base plus the first decoded offset. The
0x3897760 SIMD prefix check covers bytes 0..23. The success arm swaps
the final qword. On failure RSI still references byte zero when EDX
becomes 32. The call to 0x4592620 writes at result+32. Its doubled
length and final stores give (64, allocation, 64) on normal return.
The scalar lookup alphabet is at 0x455d40. Tag zero accompanies a
high-bit-only word at +8 and a borrowed 14-byte label at +16/+24.

| Failed word | Packed error transport | CoreWriter handoff |
| --- | --- | --- |
| Offset | 0x392c828 takes capacity via RDX, pointer and length via XMM1 and stack +0xc0 | +32 via RCX, +40/+48 via XMM0 |
| Child length | 0x392c948 takes capacity and pointer via XMM1, length via XMM2 | Same fields after 0x38bf376 |

The static move analysis labels individual reader result bytes and
tracks them through both frames. It checks byte 0 and bytes 8..55,
excluding padding and inactive storage. Both routes preserve all 49
at caller RSP+0x80 after 0x38bf406 jumps back to 0x38bf2ca.
At 0x38bf35f the caller passes that address to 0x38f9750.
Bit zero of 0x6fe is clear. For tag zero, negating the +8 sentinel
sets overflow, skipping the borrowed label release at 0x38f9790.
The nonzero +32 size selects the +40 pointer. The tail jump at
0x38f9804 passes (allocation, 64, 0) through GOT 0x64df4a0.
R_X86_64_RELATIVE at 0x1349b8 binds it to image VA 0x635de30,
the same slot as the skipped release. This supports a single owned
hex buffer on either path. Allocator internals remain unverified.

Controls independently toggle bit 3 of the store displacement at
0x392c8ae or 0x392c96e in a private instruction copy after digest
checks. Re-decoding and repeating the transfer loses identity at
+32..55 or +32..47 respectively. No target file changes.

Assumptions include normal helper returns, preserved callee-saved
registers and the indexed CIEs' signed PC-relative FDE encoding.
The verifier checks actual FDE fields, full raw body hashes without
masks and selected instructions. It assumes the indicated branches,
without testing runtime reachability. This ABI is compatible with
manual array access too. Neither 2.0.1 nor 2.1.1 is established as a
target build dependency. No source build, macro version identification,
whole-function equivalence or gate change is claimed.

Test results: macOS arm64, Python 3.12.14, Capstone 5.0.7, pyelftools
0.33. Static replay and both corrupt controls passed from the root.

```sh
p=research/work-items/RE-002-node115-local23-derive-more-impl-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

Runtime logs: [offline.log](offline.log) contains static observations only.
The shared doctor and verify logs were reviewed separately. No captured
program ran.

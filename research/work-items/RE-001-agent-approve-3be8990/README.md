# RE-001 #3914 · Primary agent approval at 0x3be8990

Component l1-shared, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 8e5c836fd4. This extends the MIT Rust probe in
[RE-010-node115-agent-approve-partial](../RE-010-node115-agent-approve-partial/)
and preserves its six differing bytes as a negative control. The question is
whether the complete primary write can be compiled with both low-bit tests.

## Offline replay

Run in the repository root on Linux x86-64 with Python 3.12.3, pyelftools
0.33, rustc 1.95.0 (59807616e) and GNU binutils. Neither ELF runs.

```sh
A=research/work-items/RE-001-agent-approve-3be8990
tmp=$(bash "$A/build.sh")
python3 -B "$A/census.py" "$tmp"
objdump -d -Mintel --start-address=0x2c75b1c --stop-address=0x2c75bb0 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3be8990 --stop-address=0x3be8dc1 artifacts/node/115/hl-node
readelf -Wr "$tmp/first/release/agent_approve_probe"
python3 tools/byte_window_overlaps.py
```

build.sh stages the locked probe under work/ and replaces the approval
module and derived Address hash with approval.rs. The raw 20-byte
hash input follows EDX = 0x14 at 0x47174ac before the call to 0x45927a0
(see RE-002-node115-indexmap-hash-calls-link). Both clean target directories use release
ThinLTO, four CGUs, optimization level 3, overflow checks, hashbrown
inline-more and linker --emit-relocs. Use census.py with --write to
regenerate census.json and bodies.bin. Registration uses
`python3 -B "$A/register.py"` then `make catalogue` with the packet
staged. The wrapper uses the census registrar and shard_byte_windows
on the one new row, preserving existing inline rows.

## Observations from node #115

ELF VAs, end exclusive. The .text FDE covers 0x3be8990..0x3be8dc1.
The call at 0x2c75ba8 uses the sole RELATIVE slot pointing to that
start, 0x64e7ed0. At 0x2c75b1c RSI takes exchange +0x3af0.
This checks one call path. Other ways to enter the function are possible.

The zero-key path calls 0x4715c00 and tests bit zero of [rsp] at
0x3be8ad9. The other path reads the reverse and primary maps through
0x4716b00 and 0x4716d90. Mismatches return 0x54. A matching renewal
calls 0x3eca380 and skips the pending write. On a reverse miss the two
insertions go to 0x3eccdb0 and 0x3eca380. After the 36-byte result copy,
0x3be8b82 tests the same bit. The two branches have opposite senses,
converging on the pending write for a set bit. The success tag is 0x1a2.

The pending path uses the double 6.0 at 0x458e08 and a 12-byte fallback
at 0x4679d0. The clock paths, set insertion, pending map insertion and
drop are recorded by address in census.json. Unwind cleanup reaches
0x392ffe0 and _Unwind_Resume via the PLT at 0x63f0a50. Both PLT stubs
resolve through JUMP_SLOT entries of that name.

## Inference and comparison

The result represents a displaced primary. Its address is scheduled at
now plus six seconds, saturating at the maximum timestamp. The prior
Rust if-let compared a whole dword to 1. Returning immediately for
renewal alone retained that comparison. Testing the tag byte while
keeping the shared None arm introduced a third test (1,091 bytes).
The combination of early return and low-bit read matches. This is an
explicit ABI hypothesis for a static probe. Const evaluation checks
the 36-byte Option, address offset within MainAgent and tag byte for
None, Some without expiry and Some with expiry. The unsafe tag read
and unchecked unwrap depend on that pinned representation. They do
not establish portable Rust layout or the original source spelling.

One distinct full body, 992/1,073 raw bytes equal, 989/989 equal
outside 15 PLT32, four GOTPCREL and two PC32 fields (all four bytes,
addend -4). Both builds agree. All destinations, literal bytes, symbol
classes and repeated endpoint relationships are checked. Several hash
symbols alias one address. No alias is counted twice. The comparator
rejects a bit flip at each of 1,073 offsets, two one-byte extent changes
and the old probe at offsets 329, 330, 334, 498, 499 and 503.
census.json keeps every raw difference and both hashes. The 36-byte
LSDA agrees. FDE bytes agree except the CIE link, initial PC and LSDA
pointer at [4,12) and [17,21). CIE bytes agree outside the indirect
personality pointer [19,23). Its target slot 0x64efa28 resolves to
0x5cad7b0. Its probe counterpart resolves to rust_eh_personality.

## Limits and next step

The helper names and types are inferences. This compares the call
boundaries only. The derived array hash produced a 403-byte caller. With
the 20-byte write the probe instead has a 355-byte hash wrapper,
versus 363 at 0x4717440. Its outlined Address::hash accounts for
0x14 input bytes at probe VA 0x18fd0. Each core insert is two bytes shorter. Seconds
conversion is 395 versus 545 bytes and BTreeMap insertion is 2,658
versus 389. Even equal-size helpers require separate comparison.
The stand-in allocator, personality body, external unwinder and linked
layout remain open. No vtable edge was observed here. No execution,
behavior, complete denominator or identity gate is claimed. Next
test IndexMap 2.10.0 against the three core insert helpers.

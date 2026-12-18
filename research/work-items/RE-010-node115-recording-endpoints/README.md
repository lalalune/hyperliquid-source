# RE-010 #3924 · Recording transfer endpoint selection at 0x557dbc0

Component action-dispatch. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision f402f7d9a6. Static ELF virtual addresses throughout.

Does the recording layout explain the remaining shared selector behind
SendAsset and AgentSendAsset? One complete 431-byte function qualifies
after relocation checks. There are zero raw-identical functions and zero
unmatched functions in this one-function comparison. No gate change.

## Evidence

The 873-byte FDE at 0x4e0fd10 references the signed relative table at
0x915b34. Two routes reach the same selector, each also called directly
by a recording entry wrapper. [census.json](census.json) records the
table words, direct calls, target bytes, compiler fields and frames.

| Arm | Block | 122-byte guard | Guard call | Entry wrapper | Wrapper call |
| --- | --- | --- | --- | --- | --- |
| 69 | 0x4e0fead | 0x59daa00 | 0x59daa6c | 0x55049d0 | 0x5505050 |
| 81 | 0x4e0ff61 | 0x5868e40 | 0x5868eac | 0x551b1f0 | 0x551b870 |

FDE 0xf85a5c covers 0x557dbc0..0x557dd6f exclusive. At +0x1d the
instruction `4c 8d ae 30 13 00 00` forms the table address. The two calls
at +0x2a and +0x54 use that address and branch to +0x8c on a result tag
other than 0x1a2. At +0x6d, `41 80 bf 1c 4e 00 00 00` tests the disabled
byte. Nonzero produces 0x108. The subsequent lookup uses context +0x90.
On a miss the error tag is 0x107. The zero-length case uses pointer 1
without allocating. On success the two saved values and (4, index)
feed the set collector at +0x14a.

## Implementation and comparison

[census.py](census.py) builds the repository's MIT
[endpoint Rust probe](../RE-010-node115-dispatch-low-endpoint-keys/main.rs)
with its locked dependencies. The only source changes in the temporary
copy shift the DEX table and disabled flag by 0xb70, including the test
layout. Substitution of either 0x2c36940 or 0x557dd70 leaves four
non-relocation differences at offsets 32, 33, 112, 113. Both already have
their own comparisons. The recording function gets one window across
all four callers.

[bodies.bin](bodies.bin) is the linked symbol without placement edits.
406/431 raw bytes and 399/399 bytes outside eight 4-byte signed PC-relative
fields agree. The verifier checks addend -4, opcode, symbol, ELF kind,
destinations on both sides and a separate node call for each binding.
Offset 331 is PLT32. The others are GOTPCREL.

| Offsets | Node binding |
| --- | --- |
| 44, 86 | 0x64e5100 → 0x446ad60 DEX lookup |
| 279 | 0x64e50f8 → 0x46dbba0 token lookup |
| 331 | 0x451e890 set collector |
| 354, 427 | 0x64df498 → 0x141e264 allocation error |
| 369 | 0x64df480 → 0x6355830 allocator |
| 392 | 0x64df508 → memcpy import |

The linked probe and node have equal 24-byte CIEs, 64-byte FDE tails
including padding, and equal covered length after resolving record and
code pointers. Neither has a personality or LSDA here. Controls reject
a bit flip in each of the 399 unmasked bytes individually, each of the
eight destinations on each side and mutations of both unwind records.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, pyelftools
0.33, rustc 1.95.0 (59807616e), edition 2021, 16 CGUs, ThinLTO, opt-level
3, checked overflow, vendored dependencies and linker --emit-relocs.
The script checks the digest before building. Only rebuilt tests run.
The first command refreshes the packet. The second makes a fresh build
and checks identical output including callee hashes. [Offline result](offline.log).

~~~sh
p=research/work-items/RE-010-node115-recording-endpoints
python3 -B "$p/census.py" --write --tests
python3 -B "$p/census.py" --tests
python3 -B -m unittest tests.test_dispatch_low_endpoint_keys_115 tests.test_action_entry_inventory_115 tests.test_unwind_comparison_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
~~~

## Inferences and limits

The names and valid metadata assumption follow the endpoint probe.
Its two tests cover invalid first and second DEX, disabled token lookup,
empty and unknown names and duplicate endpoint keys. They exercise the
reconstruction. Callee hashes and destinations bind calls without
establishing full helper or imported implementation identity. In particular
the probe and node sizes differ for DEX lookup (189 vs 386 bytes), token
lookup (1,984 vs 1,292), collection (286 vs 287) and allocation (178 vs 194).
The equal 21-byte error helper extent alone gives no byte credit. No vtable
dispatch occurs within this extent. Data layout outside these fields,
caller identity, integration, runtime behavior and whole ELF identity
remain open. Next check the recording caller error paths against the DEX
[conversion evidence](../RE-010-i3920-dex-registry-ownership-name-result-flow/README.md)
at 0x446ad60.

# RE-010 #3914 · Join all five AgentTracker collections

l1-shared, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base a86f01053aaeb047ccd892a695d1f098404b3ace. From the root run
`bash research/work-items/RE-004-node115-nonce-key-decode/extra-map/replay.sh`.
offline.log includes tool versions, hashes and selected instructions with
ELF VAs (subtract 4096 for text file offsets) from complete FDE decodes.
Only reconstructed Rust executes.

## Caller and data evidence

0x1d81d5f and 0x1f2c2fd directly call 0x1ed1180. Each success path
moves two leading words separately and copies 344 bytes via slot
0x64df508 (memcpy), indicating a 360-byte tracker. Field identification
and missing-field behavior follow tracker-fields, tracker-object and
positional-parent. Both 0x1ed16e3 and 0x1ed21bd reach 0x1e2c090.
Its loop at 0x2b56ae0 reads pairs through 0x1dc79c0. Address conversion,
extra-list conversion and closing delimiter all precede insertion.

0x2b56c1b passes user in RDX and vector in RCX. The wrapper copies
20 and 24 bytes into arguments RCX and R8 at 0x2b6c649. In 0x26f37a0
a candidate index scales by 56. The comparison combines 16 bytes at
+32 with four at +48 using zero-extended MOVD lanes and PAND.
Mask 0xffff reaches the exchange at 0x26f3aa0. It returns the old
vector at +8. Append instead returns the high-bit sentinel at +8.
Only this sentinel repeats the loop at 0x2b56c32. Even a zero-capacity
old vector proceeds to the duplicate key message at 0x2b56cc5.

## Comparison and scope

Previously a callback supplied extra agents. Independent Rust in
sequence/pending/main_map.rs now decodes all five known fields and
delegates only unknown members. The offline release probe checks both
forms, offsets, main and extra entries, reverse rows, nonce sets and
pending clocks. 20,492 static cases agreed, including depth and
malformed pair precedence. Of 20,480 user byte variations across both
orders and forms, prefix-only and suffix-only equality change 4,080
and 16,320 results. Accepting replacements changes 80. Treating empty
vectors as vacant changes 40. All 30 tests passed in both profiles.
On this base make catalogue-check exited 2 with
`Stale catalogue: README.md; run make catalogue`. Shared files untouched.

No byte registration, normalization, runtime, native hash table,
cleanup or full gate claim. The model preserves successful insertion
order and early failure, excluding native error payloads. Next map
the five 72-byte regions within the observed caller transfer and
verify their physical order against stores in 0x1ed1180.

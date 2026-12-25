# RE-011 #3922 Forwarded response exponent diagnostics

evm-rpc, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 1dbab69412afe60990cb5a32dd7c653175d39a3b. Static evidence only.

## Reproduce

From repository root on Linux x86-64 with versions in offline.log.
Only Python and GNU readelf inspect the captured ELF.

    d=research/work-items/RE-016-node115-raw-response-translation/exponent-diagnostics
    python3 -B "$d/check.py" > work/exponent-diagnostics.log
    cmp "$d/offline.log" work/exponent-diagnostics.log

## Evidence

Sibling response-significand left two call pairs and three location
pairs open across the complete 648-byte exponent readers at ELF VAs
0x1700420 and 0x5c515f0. offline.log records indexed .eh_frame extents,
body hashes, raw instructions and RELATIVE entries. The two call sites
at offsets +0x1fd and +0x226 in each reader reach 0x17009c0 and
0x5c52670 respectively by reader. Tag 13 jumps to the tag 5 continuation
after replacing the stack word. Tag 14 takes the other call.

Both 71-byte FDEs load pointer, length and current cursor from reader
offsets 24, 32 and 40. Neither increments the cursor before 0x5c56920.
The tail jump via 0x64e0b08 supplies the payload, line and column to
0x5c54800 (see trailing-position for the contrasting peek path).
The resume edge targets 0x63f0a50 and the secondary unwind edge uses
0x64df4c0. Cleanup reaches unequal FDEs 0x1704680 and 0x5c537a0
(44 and 242 bytes). For these nonzero tags with low word unequal to
one, both take JNE to the return sequence, skipping payload disposal.

The three LEAs in each reader resolve to two records per reader.
0x640bdc8 and 0x64c20a8 share the relocated file at 0x443bc0
(serde_json/src/de.rs line 611 column 19), while 0x640c070 and
0x64c20d8 share 0x4365e0 (read.rs line 570 column 9). Full path
hashes replace build directory text. The first two sites use different
panic destinations despite sharing the same location within a reader.

## Results and limitations

One target-to-target helper comparison, 53/71 raw bytes equal.
51/51 equal outside five four-byte displacements at offsets 23, 42,
53, 61 and 67, checked separately against actual destinations.
16 one-bit changes to decoded operands or records rejected. No compiled
Rust comparison, registration or gate. Cleanup equivalence is restricted
to these three tags. Panic body behavior, landing pad metadata and CPU
dispatch remain open. Next test consumed error coordinates against
reconstructed Rust across both exponent paths.

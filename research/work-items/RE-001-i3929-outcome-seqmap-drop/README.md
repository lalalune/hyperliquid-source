# RE-001 #3929 · Outcome history SeqMap cleanup

Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation / rust-core. Static replay of helpers[0x18903b0] in
RE-001-node115-l1-history-asset/exchange/comparison.json, from its
rustc 1.95.0 ThinLTO build. The indexed extent is 0x18903b0..0x1890458.

| Caller | Stack offsets passed in RDI, in call order |
|---|---|
| 0x17fbf60 | 8 |
| 0x1872fd0 | 368 |
| 0x18d5760 | 80, 472, 848 |
| 0x18e6ae0 | 8, 8, 8 |

The verifier decodes all four callers and checks all eight call sites
and preceding LEAs. The enclosing 0x18d5760 remains unclaimed.

For a nonempty table of n power-of-two buckets with mask m = n − 1,
the first sized release rounds 8m + 23 down to a multiple of 16 and
adds m + 17. This gives 9n + 16 for n from 2 to 2^31 in the model.
The two diagnostic locations agree with the hash table source rows
2489 and 169. No allocation behavior outside this range is inferred.

The vector path uses a separate scale. The registered element drain
steps by 192. Both the normal release here and the unwind helper at
0x1893e40 shift capacity by six and triple it before tail-transferring
to the same deallocator slot. Both reach the same drain. This separates
bucket storage from row storage without attributing the surrounding
business logic to a particular module.

139/168 raw and 136/136 stable bytes agree. Verify eight destinations
and reject one flip per byte. Only the map cleanup receives credit.
No captured code ran.

From the checkout root with the pinned index and Capstone

    a=research/work-items/RE-001-i3929-outcome-seqmap-drop
    (cd "$a" && sha256sum -c MANIFEST.sha256)
    python3 "$a/verify.py"
    PYTHONPATH=tests python3 -m unittest test_outcome_seqmap_drop_115
    python3 tools/byte_window_overlaps.py

Initial registration used verify.py --emit followed by make catalogue.

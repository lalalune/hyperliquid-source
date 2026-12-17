# RE-009 #3910 archive block identifier errors on node #115

Linux x86-64, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base b7afab26968638c5f50e58fd5f8796fe725a398a plus the accompanying
src/node115-db/archive-block/tests/variant_bytes.rs. All addresses are ELF VAs.

The [archive reader packet](../RE-009-node115-archive-block-reader/README.md)
established the identifier spelling. Its envelope test changes seven ASCII
bytes in a fixstr. What happens when the same malformed bytes arrive as a
binary identifier and as a string? The archive-block unit uses Serde 1.0.228
and rmp-serde 1.3.0. The DB crate's offline block table and the optional
native RocksDB and Tokio adapters do not perform this dispatch.

## Observations

[Offline output](offline.log) records five actual .eh_frame extents, complete
linear decodes by instruction count and body digest, selected instructions,
dispatch bytes and both linked Rust visitor bodies. Every immediate branch
within those decodes lands on a decoded instruction boundary in its FDE.
The checks cover selected indirect edges only.

* The caller at 0x17b83d3 sets EDX to one and calls 0x18c10c0. For a fresh
  marker, 0x18c1141 indexes signed offsets relative to 0x4b7e18 by the
  full byte. Entries c4/c5/c6 lead to 0x18c1342/128e/126f (same high
  digits). After the length check at 0x18c14b6, DL selects the bytes path.
  The call at 0x18c14d5 returns through 0x18c1168 without rewriting the error.
* Fixstr masks five bits. d9/da/db dispatch to 0x18c13c6/1392/13e1.
  At 0x18c1548 the indirect slot resolves to 0x16815e0. This helper checks
  high bits, continuation ranges and stores the failing offset at +8 with
  discriminant one. The other path calls the string visitor at 0x18c1581.
  For discriminant one the caller retries the original bytes at 0x18c155f.
  If the temporary result lacks success tag 9, 0x18c15d3 writes tag 7,
  retains the validation detail and calls 0x189f500 on the temporary.
* At 0x22dc350 eight failed comparisons converge on 0x22dc398. The
  indirect call uses 0x141ca00, which writes EF BF BD. The variant list
  at 0x642d0b8 points to seven bytes at 0x5eab42. The error call at
  0x22dc3ca targets 0x17fbba0. The verifier resolves the ELF RELATIVE
  relocations for those data and indirect calls.

## Inference and limits

For a single high-bit replacement in ASCII Reth115 the bytes cannot be
valid UTF-8. The binary route reports an unknown variant with replacement
text. The string route discards that diagnostic and reports Utf8Error at
the changed position. The names follow the pinned decoder and Rust tests.
This extends the caller evidence without changing production decoding.
Exact target diagnostic formatting, unrelated tags, multi-byte invalid
sequences, arbitrary nested payloads and helper equivalence remain open.

The earlier ThinLTO/Jemalloc result was 200 bytes and an exploratory
ThinLTO/Jemalloc build here also gave 200. The two replayed stock release
builds give 209 and 206 against 203. Both implement the length and byte
guards and success tag. The envelope build shares an 82-byte raw prefix,
but cleanup passes EDX=1 where the target clears EDX before calls through
0x64df4a0. No masks, no registerable full body, no storage gate change.
A next comparison could isolate allocator code generation on both cleanup paths.

## Evidence

Change types: non-ui

Test results: Linux AMD64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.32,
GNU nm 2.42, rustc 1.95.0 (59807616e). Baseline make doctor and make verify
passed. Run from the checkout root with the packet changes applied.

```sh
p=research/work-items/RE-009-node115-part-storage-08-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py"
```

Proof of change: Four existing envelope tests and one new integration test
passed. Seven encodings each accept the exact identifier, reject lengths
six and eight and distinguish 889 ASCII from 896 high-bit substitutions.
Across 12,495 substitutions, 2,688 produce lossy variant errors and 3,584
produce UTF-8 errors. The other 6,223 produce ordinary variant errors.
Six changed table entries and mutations of the visitor length, first byte
and success tag are rejected independently after digest verification.

Runtime logs: [Raw offline tests and static comparisons](offline.log).
The verifier prints the exact locked two-job Cargo command. Only rebuilt
Rust tests run. No captured code, runtime data or node services are used.

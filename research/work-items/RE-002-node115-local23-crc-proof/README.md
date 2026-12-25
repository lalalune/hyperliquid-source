# RE-002 #3929 · CRC ownership at the gzip header

Foundation / vendored-crates / crc. Base revision
`6670d3d45ec602add82c776f12ab49f3c804f210`. Linux x86-64 node #115
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses below are ELF virtual addresses.

## Question and result

Does a match with the independent implementation's CRC-32/ISO-HDLC
identify Rust `crc` at this consumer? **No.** The gzip magic branch in
`inflate` produces the same checksum through a zlib wrapper with a
32-bit length and a 64-bit table stride of eight bytes. The branch,
two argument sequences, short tail and state write explain exactly how
the match arises. This narrows attribution at one consumer.

## Source evidence

Paths here are under `src/node115-db/vendor/` at the base revision.
`alloy-eip2124-0.2.0/src/forkid.rs` uses a default `Crc<u32>` with
`CRC_32_ISO_HDLC` for the 32-byte genesis input and updates with
big-endian eight-byte fork values. Its manifest permits major version 3.
Its packaged Cargo.lock records 3.2.1. The available licensed source
`crc-3.4.0/Cargo.toml` identifies 3.4.0 (MIT OR Apache-2.0).
Neither record establishes selection in the node build.

`probe.rs` instantiates that algorithm directly from 3.4.0 with
`crc-catalog-2.5.0`. See `crc-3.4.0/src/lib.rs` for the default
`Table<1>` and `src/crc32.rs` there for the reflected lookup and final XOR.
The compile-time object provides the 256 u32 words, empty checksum,
standard check for ASCII 123456789 and checksum of the gzip magic.
The whole ELF contains zero full packed copies and one full copy
after zero extension to u64. This scan only tests contiguous encodings.

## Consumer observations

Earlier packets `RE-002-node115-zlib-crc32-table` and
`RE-002-node115-zlib-source-link` established the table and linked
comparison. This replay independently hashes and compares the three
complete slices from the latter's linked-code.bin using
`research/byte-windows/dep-native-libraries-02.json`. All 9,383 bytes
agree without masks. The labels refer to the libz-sys 1.1.22 comparison.
The separate vendored `libz-sys-1.1.33/src/zlib/inflate.c` HEAD case
and CRC2 macro corroborate the interpretation below. No version upgrade
is inferred.

1. Within inflate at 0x6305940, 0x6307169 tests bit 1 of AL and
   compares R14 with 0x8b1f. The taken equality edge reaches 0x6307966,
   optionally setting the dword at R15+0x38 to 15. Under SysV AMD64,
   0x630798a calls with (0, NULL, 0). At 0x63079a7 the arguments are
   (previous RAX, RSP+0x54, 2). The stack word holds bytes 1f 8b.
2. Both calls resolve to 0x63055c0. Writing EDX to itself clears the
   upper half of RDX before the jump at 0x63055c6 to 0x6305410.
   Null RSI gives zero at 0x63055a8. The second call complements EAX
   and branches via 0x63055b0 to the short tail at 0x63054e8.
3. The RIP-relative LEA at 0x63054f6 resolves to 0x986340. The two
   qword loads at 0x6305504 and 0x630551f index by the low byte of
   state XOR input. Indices e0 and 0c select 0x986a40 and 0x9863a0.
   XOR with the prior state shifted right eight gives a0f51d87 then
   0916b936. Length two selects the final XOR at 0x6305599.
   The inferred check field at R15+0x20 receives **f6e946c9** at
   0x63079be after mode 0x3f35 is written at R15+8.
4. Controls change the modeled stack immediate to 1e 8b or the two
   lookup scales to four while retaining qword loads. The fixed Rust
   oracle rejects eff27788 and c3ace1a0 respectively. The ELF stays intact.

## Replay

From the repository root with work/ present, Python 3.12.14,
pyelftools 0.33 and installed rustc 1.95.0 with x86_64-unknown-linux-gnu
standard libraries. Discovery used GNU objdump 2.47.20260726 with -d
on the indicated ranges. The verifier runs rustc directly for two
rlibs and a Linux object under work/. No linking or target execution.

```sh
P=research/work-items/RE-002-node115-local23-crc-proof
python3 -B "$P/verify.py" >work/recheck
diff -u "$P/offline.log" work/recheck
(cd "$P" && shasum -a 256 -c MANIFEST.sha256)
```

The checksum is a static prediction conditioned on taking this branch.
Inlining, constant folding or another implementation elsewhere remain
possible. A distinct fork-hash caller or other independent target evidence
would be needed to assign Rust crc ownership and distinguish versions.
No build closure or progress gate changes.

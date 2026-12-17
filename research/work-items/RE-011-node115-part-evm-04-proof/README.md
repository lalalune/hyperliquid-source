# RE-011 #3918 · EVM reserve request at 0x0812

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial test base ac7137e7e36c2a28c2816aa10296253ba150bc97. The source hash in
offline.txt identifies the tested lib.rs. No reference source used.

Which raw inputs reach the store? RE-004-bole-reserve-reply-115 supplied
a parser result as a stub. The sole Rust unit in src/node115-bole-reserve-reply
had gas, arithmetic and output encoding only (five passing tests on
03277004f0a6849323ff9bb44abe6c78e3a66f72, unchanged crate through base).
This change adds parse_request and a sixth test. The crate uses core only.
Its test fixture remains the RE-004 rust-vectors.tsv.

## Replay from root

```sh
p=research/work-items/RE-011-node115-part-evm-04-proof
s=src/node115-bole-reserve-reply
make doctor
make verify
cargo +1.95.0 test --offline --locked -j2 --manifest-path $s/Cargo.toml --target-dir work/evm04
cargo +1.95.0 clippy --offline --locked -j2 --manifest-path $s/Cargo.toml --target-dir work/evm04 --all-targets -- -D warnings
python3 $p/verify.py >work/evm04.out
cmp work/evm04.out $p/offline.txt
(cd $p && sha256sum -c MANIFEST.sha256)
```

Python 3.12.3. offline.txt records versions, raw selected Capstone disassembly
(Intel, x86-64), and comparisons. tests.txt records Cargo output. The verifier
compiles the Rust library and probe with rustc -O. Only independent Rust runs.

## Observations

ELF virtual addresses throughout. The verifier maps through section headers
(.text VA minus file offset is 0x1000 here), reads six PC-relative .eh_frame
records, decodes their full extents and checks internal immediate branch
destinations against instruction boundaries. The seed list is empty.
The relative relocation at 0x646e758 links the 20-byte 0x0812 address to
0x38e64b0. At 0x38e64c4..0x38e6511 unsigned length above 2000 or
1000 + 33 times length above r8 leads to the same refusal before decoding.

* 0x38e6524 calls 0x3897200. Length at most 31 yields tag 1. Otherwise the
  overlapping loads copy bytes 0..31. No later load uses the input tail.
* The 0x454f90 mask selects unpacked bytes 0..6 and shifted byte 15.
  The high half after punpcklqdq is bytes 16..23. The equality mask must be
  0xffff. The separate unsigned threshold and AND check bytes 14 and 7..13
  respectively. Failed checks call 0x3898f30, which references "(uint64)"
  and writes tag 0 at 0x3898fbf on normal return. This resolves the potential
  success edge at 0x38972fd. Success byte-swaps bytes 24..31 and writes tag 12.
* 0x38e6530 sends other tags to the "Invalid input" path. At 0x38e653f
  unsigned index >= [[rsi+16]+56] passes 0xfa and the index to 0x46de430.
  The other edge reaches the store discriminator at 0x38e6558.

## Inference and limits

RequestError names and token_count are semantic interpretations. The Rust
result retains the initial charge on success. The comparison is against a
hand-derived static branch and SIMD lane model using decoded immediates.
It assumes ordinary returning allocation and drop paths. It covers lengths
0..2001 at exact and one-short gas, nonzero tails, unsigned count edges and
all 256 single-bit words. All 4,380 agree. Corrupting byte 15 rejects the
request. Changing the last mask lane in memory in the model loses exactly
eight rejections. No target execution, compiler identity or normalization.

The catalogue already contains the decoder and three rate helpers. The
callback FDE is 2,191 bytes with no new registerable match. No gate change.
Store lookup, message construction, ownership, unwinding and full callback
integration remain open. Next trace the two ring searches at 0x4556410.

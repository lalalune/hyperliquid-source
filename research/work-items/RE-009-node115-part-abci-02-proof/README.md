# RE-009 #3923 · Resuming #115 BLAKE3 output across a block boundary

Component abci, worker part-abci-02. Linux x86-64 node #115 at
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested on base `ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf` plus this change.
Boat reported missing Git parents during sync and pinned the checkout during mirror refresh.
The assigned tree matched available origin/main `1ea8993f74015a72e62f4db038bac89fd5754044`.
Both byte catalogues lacked starts 0x41c5140, 0x36c6100 and 0x41d4610.
The RE-002 BLAKE3 Rust link packet already covers reader dependency code.

## Observations

[Static log](offline.log) records VA, file offsets, FDE addresses and hashes.
The verifier reads .eh_frame directly, decodes 398 + 402 + 231 bytes and checks
all 19 jump destinations against instruction starts within their respective FDEs.
At 0x36c61fd the caller invokes 0x160ab60, clears the byte at rsp+0x78
(reader base rsp+8), and requests 0x800 bytes via RELATIVE slot 0x64e1978.
The slot resolves to **0x1609f60**. The two direct calls at 0x1609f95 and
0x160a0c4 reach **0x1609e70** for a pending partial block and a tail.
An empty request exits before the cursor check. The bulk path shifts by six,
adds to +0x60 with carry checking and masks the remaining count by 63.
The helper ORs flag 8, limits the copy to min(64 minus byte at +0x70,
remaining length), updates that byte and compares it with 64. Equality
checks the +0x60 word against u64::MAX before increment and cursor reset.

## Inference and implementation

The two fields act as output block number and intra-block position.
The single no_std + alloc library in src/node115-abci-blake3 has no external
Cargo dependencies. Its compression, chunk tree and leaf/vote encoders stay
unchanged. Previously the public one-shot API always started at zero.
Blake3Hasher::finalize_xof now snapshots the root into OutputReader.
Its scalar fill handles both paths, preserving checked carry. Existing digest
and one-shot callers use fresh readers. Tests cover empty reads, mutation of
the original hasher after snapshot and a privately injected terminal counter.

## Evidence

Change types: non-ui

Test results: Linux x86_64, Python 3.12.3, Rust 1.95.0. Six tests each in
debug and release, three existing Python tests. Baseline make doctor and
make verify passed. Optional rustfmt --check flagged only an existing line
wrap in tests/blake3_vectors.rs:63, left unchanged.

Proof of change: For inputs of length 0, 63, 64, 65, 1023, 1024, 1025 and
2049 with byte i modulo 251, fills of 0/1/62/0/1/64/65/191/1664 bytes matched
Python blake3 1.0.12 for all 16,384 bytes. Replacing each fill with the old
one-shot call differed at 16,309 bytes starting at offset 1. Changing the
actual 0x1609ef1 compare immediate to 63 in memory failed the disassembly
check independently of the artifact hash.

Runtime logs: [Static and differential](offline.log), [Cargo](rust.log).
Replay at repository root with the installed versions recorded in offline.log.

```sh
p=research/work-items/RE-009-node115-part-abci-02-proof
s=src/node115-abci-blake3
export CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR="$PWD/work/target/abci02"
mkdir -p work
python3 -B "$p/verify.py" >work/abci02.log
cmp work/abci02.log "$p/offline.log"
cargo +1.95.0 test --offline --locked --manifest-path "$s/Cargo.toml"
cargo +1.95.0 test --release --offline --locked --manifest-path "$s/Cargo.toml"
python3 -B -m unittest tests.test_abci_blake3_root_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Limits

No captured execution. The byte oracle is independent of this crate.
The observed LtHash caller requests one aligned fill. Split reads exercise
the callee's other paths and do not imply that this caller splits requests.
No ABI, SIMD dispatch, panic payload, unwind, compiler identity, complete
relocation closure or state-root integration claim. No normalization, new
registerable window or progress gate. The 398-byte caller remains a candidate
for future compiler comparison including input ownership and cleanup.

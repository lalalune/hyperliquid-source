# RE-012 #3911 · Can the TCP greeting decoder reproduce both error returns?

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Checked on `9cfc28b10e8241a84836f4d202be4453f76ad0dc`. Static ELF VAs.

## Evidence

- Change types: non-ui
- Test results: [Two independent builds and offline tests](offline.log) include seven field exits per build and the parent differential test over 15,360 marker, prefix, tail and budget combinations.
- Proof of change: [Compiler objects, differences and relocations](results.json) retain the original 34 mismatches, the intermediate 12 and the final zero. The [placed body](placed.hex) matches all 414 bytes without masks.
- Runtime logs: [Offline log](offline.log). Only reconstructed Rust tests executed.

## Reproduce

From repository root on Linux x86-64, Python 3.12.3, rustc 1.95.0,
LLVM 22.1.2. Use the parent's locked Cargo dependencies in fresh directories.
The initial offline cache lacked tokio-macros. A locked Cargo fetch from
crates.io populated it before the offline builds.

```bash
p=research/work-items/RE-012-node115-transport-greeting-decode
q=$p/placed-decoder
for i in a b; do
  CARGO_TARGET_DIR=$PWD/work/greetnew/$i cargo +1.95.0 test --offline --locked --no-run --manifest-path "$p/Cargo.toml" --quiet
done
python3 -uB "$q/replay.py" work/greetnew/{a,b}
python3 -B -m unittest -v tests.test_transport_greeting_decode_115
sha256sum artifacts/node/115/hl-node
sha256sum -c "$q/MANIFEST.sha256"
```

## Implementation and comparison

[Replay](replay.py) uses the parent slice specialization and actual
net-utils enum decoders. The only Rust change in the generated comparison
crate expands boolean propagation into a match with immediate Err return.
The ordinary optimized build with question mark reproduces the original
[failed object](../rebuilt.hex) exactly. Running SROA and MemCpyOpt before
LLVM's default O3 pipeline restores the group error store order at 0x2ce1700
(word, dword, three qwords, tag, byte), but moves the additional-length
store before the tag at 0x2ce1619. Explicit propagation restores that
order too. This is a sufficient compiler recipe. Original source and
compiler flags remain unknown.

The parent ELF reader verifies the FDE 0x2ce1590..0x2ce172e and direct
calls from 0x27000fc, 0x2700195 and 0x27003df inside 0x2700010.
The unsigned bool check at 0x2ce15df rejects values above 1. The two
tag-18 tests guard group 0/1 and ID 0. [Fixtures](cases.rs) check
success, exhausted input, invalid fields and both four-byte budget exits.

Unplaced 390/414 equal. Apply signed S+A-P to six zero fields with A=-4.
PLT32 at +96 and +211 names the u32 decoder. The independently
[placed RE-005 body](../../RE-005-node115-bincode-fork-cross-cgu-reloc-placements/README.md)
matches all 243 bytes at 0x2cd79c0. The local scalar is still 177 bytes.
PC32 at +243/+252 references the 0..0 record and TcpId at 0x4553c0
and 0x60f742. At +352/+364 BroadcastGroup and 0..1 resolve to 0x606dc4
and 0x451270. Verify object data, target literals and RIP destinations.
Repeated zero records alone cannot identify a unique address. Every
one-byte mutation and each shifted binding fails full equality.

## Results and limitations

Propose replacing first-party transport row `node115-fp-async-greeting-2ce1590`
with decoded placed.hex at source_offset 0, start 0x2ce1590, end 0x2ce172e,
source_body_sha256 `a155458d93d8ec171c7d59ac155a452c50d29827c423acaf0233fd5c26c75bfb`.
No duplicate helper credit, global edits, unwind identity or gate request.
Next check the caller's limited decoder against the same slice specialization.

# RE-011 · #3918 · Legacy signed transaction cleanup

Slice A, bx_kg44v4m7_agent-1. Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base b106d353c. This packet and research/byte-windows.json supersede the
unmatched candidate node115-i3929-hse2-176ba60 in place. The old result
remains in prior_candidate and [wave 2 record 97](../RE-002-i3929-harness-same-extent-wave2/census.json).
The interval keeps its foundation dependency attribution. Zero new
intervals or first-party bytes. No change to the identity gate.

## What the two conversions release

The [forward conversion](../RE-011-node115-evm-signed-wire-176a1f0/README.md)
at 0x176b358 and the inverse conversion at 0x176ec19 both call the
complete FDE [0x176ba60, 0x176badf) on unwind. ELF virtual addresses are
used throughout. The callee reads a vtable pointer at +16 and dispatches
through slot +32 with the pointer at +24, length at +32 and state at +40.
On return and again on the exception path it checks the word at +248.
States 0, 2 and 3 skip the invalid Once state diagnostic.

The inferred type is Signed<TxLegacy>. The model places its OnceLock at
+216. The state follows 32 hash bytes. The other four signed variants
have state offsets +264, +280, +312 and +296. The verifier uses these
four existing intervals as controls for distinguishing the paired call
sites. They receive no registry changes. The two out-of-line inner drops
at 0x176c1a0 and 0x176c260 must map to EIP-4844 and EIP-7702 respectively.

## Evidence

Change types: non-ui

Test results: Linux x86-64, rustc 1.95.0 ThinLTO, binutils 2.42,
pyelftools 0.33. Run from the repository root with the locked crates cached.

```sh
p=research/work-items/RE-011-node115-evm-signed-cleanup-176ba60
cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml" --target-dir work/evm/cargo
python3 "$p/verify.py" --rebuild
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

Proof of change: The old untagged Legacy candidate matched 88/127 raw
bytes with seven unmasked differences at offsets 6, 7, 10, 11, 13, 14
and 15. [TxLegacy.bin](TxLegacy.bin) is the unmodified consumer crate
STT_FUNC section. It matches 95/127 raw bytes and 95/95 bytes outside
eight four-byte PC32, PLT32 and GOTPCREL fields with addend -4.
[Records](records.json) include every raw difference, the exact symbol
map, the panic message, its Location and the filename behind the nested
relocation. The verifier stages the unchanged [signed model](../RE-011-node115-evm-signed-wire-176a1f0/lib.rs)
under a workspace-relative path for stable symbol names. Widening parity
or adding a Legacy field fails even with equal extent. A control swaps two
callee associations while preserving the bijection.

Runtime logs: [Offline tests and comparison](offline.log). Only reconstructed
code ran. The inverse converter itself, the dynamic buffer destructor,
transitive callees, exception tables and complete transaction behavior
remain unverified. A layout match cannot establish original type names.

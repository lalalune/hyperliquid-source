# RE-002 #3929 — Which Rust type IDs drive #115 panic payload formatting?

Foundation, rust-std / panic. Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Repository checks at `7b56eb22394aebca03c9651c4c6216119fa96d0e`. Static analysis only.

## Evidence

Change types: non-ui

Proof of change: [Independent Rust](payload.rs) reproduces the consumer and
two concrete Any methods, including their shared 32 bytes of type IDs.
[The earlier source rebuild](../RE-002-node115-std-panic-payload-source/offline-log.txt)
matched 122 non-field bytes but emitted a different second ID. Its
`c6ef77a544a98655cf6879a90fc88443` occurs zero times in #115 .rodata.
The installed release sysroot instead produces
`2e6aeecefc4513bb1dec1078a58555b5` for String on both sides of dispatch.
This narrows the discrepancy to the build inputs for that comparison.
The reason for the other build's ID remains unknown.

Runtime logs: [offline.txt](offline.txt) records object comparisons, versions,
archive fingerprints, addresses and negative controls. From the repository
root on Linux AMD64 with the logged toolchain and Python packages run

```sh
p=research/work-items/RE-002-node115-dep-rust-std-panic-proof
mkdir -p work
make doctor
make verify
python3 "$p/verify.py" > work/panic-replay.txt
diff -u "$p/offline.txt" work/panic-replay.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier uses rustc +1.95.0 (59807616e1fa2540724bfbac14d7976d7e4a3860)
directly, no Cargo dependencies. It checks the ELF compiler path against
RE-002-build-provenance and .comment against RE-002-node115-vendor-inventory.
None of the eight inventory fork directories identifies std. This path census
cannot rule out private patches. Rust's public sysroot is used as a build
input under its upstream terms. No compiler source or target bytes are copied
into the implementation.

## Observations and interpretation

All addresses are ELF VAs. The verifier reads four actual .eh_frame records
and decodes their ranges. In the 355-byte caller, loads at 0x5c9b099 and
0x5c9b09c pass adjacent words from RBX into RDI and RSI. The indirect call at
0x5c9b0a0 resolves via R_X86_64_RELATIVE at 0x64ec938 to 0x5c9b290.
The caller stores RAX and RDX together after the call.

The 134-byte consumer loads R14 from RSI+24. Calls at +25 and +68
(decimal) obtain 16-byte results. The first equality branches to +104
and reads words at offsets 0 and 8. The second match reads offsets 8
and 16. Failure branches to +113 for the 12-byte Box<dyn Any> fallback.
The two success paths skip that fallback and join the epilogue at +125.

| Inferred type | Table VA | Size / alignment | Method at slot +24 | Shared constant |
|---|---|---|---|---|
| &str | 0x64c3e20 | 16 / 8 | 0x5ca55f0 | 0x4503e0 |
| String | 0x64c4120 | 24 / 8 | 0x5ca55e0 | 0x454c30 |

For each typed Rust static the verifier follows two object relocations to
the type_id implementation. It verifies table layout and the target dynamic
method relocation. Each 14-byte leaf returns the same constant used by the
corresponding comparison. These are compatible dispatch tables. Whether
particular runtime payloads reach this caller with these tables is untested.

## Comparison limits

The verifier places each object constant by unique exact content in .rodata
and computes five PC32 fields as S + A - P independently of target code
displacements. All 162/162 linked code bytes and 44 distinct data bytes
agree without masks. Flipping a displacement or corrupting the String ID
fails replay. Frame pointers reproduce the consumer but yield a 19-byte
owned method. Disabling them reproduces both leaves. These separate builds
do not establish original flags, exact dependency graph or whole-ELF identity.

Catalogue windows node115-std-5c9b290 and node115-file-5ca55e0/5ca55f0
already cover the code. No new range or gate requested. Caller body equality,
drop glue and other vtable slots remain outside this result. A next question
is which build metadata changes the earlier rebuilt alloc String type ID.

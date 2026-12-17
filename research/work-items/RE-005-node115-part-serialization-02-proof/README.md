# RE-005 #3907 ClientBlocksError diagnostic consumer

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT reconstruction. Tested base 5b43092ef2a0c940c8779189425159777cd00627 plus the files in this commit.

## Evidence

- Change types: non-ui
- Proof of change: The assigned no_std lib.rs decodes the nested prefix and delegates pair reads to the path dependency node115-u64-reader-state. Its probe.rs renders numeric codes like e3:2:4 and variant:7. The new Cargo example reconstructs compact diagnostics for all four reachable error tags and reports consumed and charged counts. It accepts decimal budget then decimal bytes per line, starting charge zero. Success prints just the index as a control. The original probe, library, dependencies and default run target remain unchanged.
- Runtime logs: offline.log includes selected Capstone disassembly, RELA bindings, real Rust commands, comparison counts and release rows. checks.log records the Rust tests.
- Test results: 38/38 comparisons per profile and eight tests per profile. Run from root with Python 3, Capstone, pyelftools and Rust 1.95.0.

```sh
p=research/work-items/RE-005-node115-part-serialization-02-proof
c=src/node115-client-blocks-error
make doctor
make verify
export CARGO_TARGET_DIR=work/02build
cargo +1.95.0 test --all-targets --offline --locked -j2 --manifest-path $c/Cargo.toml
cargo +1.95.0 test --all-targets --offline --locked -j2 --manifest-path $c/Cargo.toml --release
cargo +1.95.0 clippy --offline --locked -j2 --manifest-path $c/Cargo.toml --example client-blocks-diagnostics -- -D warnings
rustfmt +1.95.0 --edition 2024 --check $c/examples/client-blocks-diagnostics.rs
python3 -B $p/verify.py >work/02replay
cmp work/02replay $p/offline.log
(cd $p && sha256sum -c MANIFEST.sha256)
```

## Observations

The earlier RE-005-client-blocks-error-115 packet covers logical reads. RE-005-node115-serialization-codec-wave6 already compares the parent. Here the question is how the error fields map to the separate diagnostic consumers. The catalogue lists the crate under serialization and the seed list is empty. The verifier uses the FDE index as a locator, checks actual .eh_frame CIE links and PC ranges, partitions ten bodies and checks direct jump boundaries plus selected indirect edges.

Outer 0 then nested 1 reaches 0x5aac9ec. For index >6 the unsigned branch at 0x5aaca0d takes 0x5aacb32. BPL holds 5 from 0x5aac958. The shared stores at 0x5aacbed onward place it at output +8, index at +12, name and length at +16/+24 (SHUFPD selects the high qword at 0x451738), and descriptor pointer at +32. The enclosing result tag at +0 is separately 5. Reader failures use the same packing via 0x5aacaad or 0x5aacbcf.

Relative dispatch 0x46a86c[5] selects 0x1608c29. Relative to the inner error, it passes +8, +24 and +4 with type_name, allowed and found. The allowed vtable at 0x6403248 has an R_X86_64_RELATIVE entry at +24 to 0x1609100. Its zero arm uses +8/+12 as min/max. The actual descriptor at 0x451c60 gives 0 and 6. Flipping its max low bit in memory after authentication must fail the independent dispatch-bound check.

Tag 3 uses bytes +1/+2, written by 0x5822700. At 0x582127d the u64 reader splits at length eight. Marker 254 selects table slot 3, leading to expected tag 3 on the short route and 2 on the fast route. Both pass found tag 4. Formatter slots 0x6403200 and 0x6403220 select direct and indirect integer lookup using the same lengths and relocated pointers. Thus one extra trailing byte changes U64 to U32 and retains the marker. The replay challenges both field positions for indices 1/5/6, plus invalid u32 markers, truncation, budget refusal, valid index 6 and invalid 7 through u32::MAX.

## Interpretation and limits

The field correspondence follows offsets, literals and dispatch. Compact punctuation follows Rust Debug conventions, consistent with the separate bincode-fork error.rs and de.rs reconstruction. No claim that this particular caller invokes logging or that the diagnostic appears on wire. This is a static comparison with manually interpreted cases, no captured execution, exhaustive CFG proof, native ABI, compiler identity, new registerable byte window or gate change. No byte masks. Full suite left to integration.

During development make verify rejected an edit to the previously hashed lib.rs. Restored its exact bytes and used the Cargo example instead. Crate-wide fmt check also found pre-existing differences in tests/target_behavior_115.rs. Only the new Rust file was formatted and checked.

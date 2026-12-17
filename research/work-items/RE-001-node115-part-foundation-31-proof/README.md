# RE-001 #3906 node #115 non-null length rollover

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation worker part-foundation-31. MIT test and analysis.

## Question and observations

Does the actual release Rust implementation traverse a non-null buffer beyond
4 GiB? RE-014-checksum-selector2-115 argues this manually. Its large null
cases take the early exit. Here the dependency-free no_std lib.rs (unaligned
word, lane, finish and raw entry) is unchanged. target_emulation.rs checks
988 rows and target_vectors.rs exercises short cases. The new Linux x86-64
integration test uses a real initialized Vec and the same public entry.

offline.txt records the decoded .eh_frame extents and body hashes via
tools/checksum_selector2_rust.py native_record, plus direct Capstone decoding.
All 110 leaf instructions are reachable in the static CFG including both
conditional successors. No masks. The selector-2 arm restores the length in
RSI and zeros EDX before the 0x616bcd6 tail jump. At 0x61da8c4 R8 takes
all of RSI while R9D takes ESI. The unsigned backedge at 0x61da948 compares
the advanced pointer against base + length - 15. For nonwrapping valid
buffers of length at least 16 this gives floor(length / 16) stripes.
The bound is at least base + 1, so the below-condition move at 0x61da962
does not select 16. The aligned advance remains 64-bit. Only the low
four bits select the remainder and 0x61da981 adds the low 32 length bits.

## Derivation and limits

For seed zero the first four little-endian words each make the corresponding
initial lane plus word times its observed multiplier zero modulo 2^32.
Rotation and multiplication preserve zero. Thus all subsequent zero stripes
through the boundary leave the lanes zero. The verifier skips those stripes
algebraically and uses extracted operands for the remaining stripe, tails
and final shifts. Rust reads the entire allocation on each full call.
At 2^32 - 1 the last 15 bytes are zero tail bytes. At 2^32 the combined
value and length term are both zero. Bytes 1 through 17 beyond that point
exercise the byte, word and next full stripe paths. Six shortened calls
using only the low length disagree. Changing 0x11 to 0x10 at offset
4294967312 changes be2e2f74 to 6f1eaea4 in both calculations.

This challenges traversal and tail addressing for these fixtures only.
The zero run cannot detect every skipped middle stripe. Nonzero states
across the entire run remain untested. No captured execution, caller-size
reachability, compiler identity or new registration credit. The existing
vendor row already covers the leaf. No gate changes.

## Evidence

- Change types: non-ui
- Test results: Linux AMD64 rustc 1.95.0 LLVM 22.1.2, Capstone 5.0.7.
  Four release integration tests pass including the explicitly enabled large
  test. It needs over 4 GiB virtual address space and is opt-in for normal CI.
- Proof of change: verify.py compares fresh Rust output to seven static
  predictions and the mutated input. A narrowed traversal fails all six
  comparisons at and above 4 GiB.
- Runtime logs: offline.txt and tests.txt contain the offline results.
  Replay from repository root with the target materialized.

```sh
p=research/work-items/RE-001-node115-part-foundation-31-proof
make doctor
python3 -B "$p/verify.py"
cargo +1.95.0 test --offline --locked --release -j2 --manifest-path src/node115-buffer-hash32/Cargo.toml --target-dir work/f31/cargo --tests -- --include-ignored
rustfmt +1.95.0 --edition 2024 --check src/node115-buffer-hash32/tests/length_rollover.rs
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify
```

Tested tree based on 2973fb5647009ec74c3ae5219c0a7535e87a8f9d plus this packet and tests/length_rollover.rs.

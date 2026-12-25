# RE-012 #3911 · Listener Msg selection on Linux x86-64 #115

Target `artifacts/node/115/hl-node` SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static offline comparison only.

## Observations

The seed list is empty. The catalogue already credits the 102-byte identity reader under `node115-fp-w6-serialization-2cd7d20`. This extends the [limit binding](../RE-012-node115-listener-limit-binding/README.md) into its caller. The verifier resolves indexed FDEs in .eh_frame and disassembles the 3145-byte caller at 0x2b6aea0. Calls at 0x2b6aec6 and 0x2b6af16 reach 0x2cd7d20 and 0x2cd79c0 respectively. Both result tags must equal 0x12 to reach the kind load.

At 0x2b6af2b the dword load zero-extends into r8. Unsigned values above 6 branch to 0x2b6b1f0. For 0 through 6 the signed dwords relative to 0x604ba4 give seven separate blocks. Their first direct calls in order reach 0x232bd60, 0x2e3c6c0, 0x2cd7830 three times, 0x2706b60 and 0x2706fa0. See offline.log for every entry, call site and extent.

The default path takes three bytes at 0x606c77 (Msg), points to 0x451c60 and sets r13b to 5. At 0x2b6b030 the original kind shifts left 32 bits into the word stored at output+8, with tag 5 in its low byte. The pointer, length and descriptor follow at +16, +24 and +32. This path returns without calling a body reader.

## Interpretation and limits

The unsigned guard and descriptor dwords at +8 and +12 support an inclusive allowed range of 0 through 6. UnexpectedVariant projects these fields, the label and the found value. No padding or Rust ABI is assumed. dispatch::body_decoder groups only the first decoder calls. The original kind remains available for distinct continuations. Existing decode_prefix intentionally accepts any decoded u32, including u32::MAX as tested on main. Callers explicitly select the next step.

lib.rs uses node115-u32-varint and node115-frame-stream with its tcp-frame-plan and lz4-decode dependencies. tests/dispatch.rs exercises the compressed path and malformed varint. The initial in-place edit failed make verify because the original packet pins lib.rs and tests/contract.rs. Both were restored. The new dispatch.rs is a standalone module imported by the integration test and probe, outside the pinned library exports. pool.rs is a separate projection outside this Cargo module graph and remains with the coordinator. Body decoding, further charges, authentication and connection handling remain open. No compiler byte match, registration or gate credit claimed.

## Evidence

- Change types: non-ui
- Test results: Linux AMD64, rustc 1.95.0. Tested parent below with the submitted changes. Eight existing contract tests and one dispatch test passed.
- Proof of change: probe.rs maps the five Rust outcomes to the stated first callees and compares all seven slots plus four rejected values with the ELF-derived dispatch. Redirecting the final slot in a copy of the actual table to slot 5 produces a mismatch even though both destinations are valid blocks.
- Runtime logs: tests.log and offline.log capture offline stdout. Only the independent Rust code runs.

From the repository root with the #115 FDE index present, Python 3.11+, Capstone 5.0.7 and pyelftools 0.32, replay with

```sh
p=research/work-items/RE-012-node115-part-transport-12-proof
make doctor
make verify
cargo +1.95.0 fmt --manifest-path src/node115-listener-prefix/Cargo.toml -- --check
CARGO_TARGET_DIR=$PWD/work/t12build cargo +1.95.0 test -j2 --locked --offline --manifest-path src/node115-listener-prefix/Cargo.toml -- --test-threads=1
python3 "$p/verify.py" >work/t12-replay.log
diff -u "$p/offline.log" work/t12-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Tested parent b4817022ae0737c414368847ad8a44fc441a6828.

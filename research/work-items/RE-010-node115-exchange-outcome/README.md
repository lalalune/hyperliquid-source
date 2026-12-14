# RE-010 exchange outcome status and address recording

**Target** Linux x86-64 node #115, `artifacts/node/115/hl-node`  
**SHA-256** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`  
**Source** `043140db1f03cf49f10d462436a5f385ad28abb3` plus the local changes hashed in [validation.txt](validation.txt).

Which effects of the two `impl_outcome.rs` handlers are observable on the owner, diagnostic call and returned tag? This extends the edge observations at `0x555d0c8` and `0x555d178` and the negative experiment in RE-004 wave 20. The exchange implementation is in `src/exchange/src/outcome.rs`, with state in `orchestrator.rs` and regression tests in `src/exchange/tests/outcome.rs`.

## Reproduce

Run from the root with Python 3.14, rustc 1.95.0 and previously cached Cargo dependencies. All addresses below are unrebased ELF VAs. Only synthetic inputs and static interpretation of the authenticated bytes are used. The verifier executes an independently authored Rust comparison program. Both object probes are unlinked.

```bash
O=research/work-items/RE-010-node115-exchange-outcome
python3 -B "$O/verify.py"
python3 -B "$O/identity.py"
(cd "$O" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --locked --offline --manifest-path src/exchange/Cargo.toml --target-dir work/exchange115/build -j 3
cargo +1.95.0 test --locked --offline --manifest-path src/exchange/Cargo.toml --target-dir work/exchange115/build -j 3 --release
cargo +1.95.0 clippy --locked --offline --manifest-path src/exchange/Cargo.toml --target-dir work/exchange115/build -j 3 --all-targets -- -D warnings
make verify test catalogue-check
```

## Observed behavior

[records.json](records.json) includes both complete target bodies, their file offsets, caller slices, the two collection helper hashes and the resolved diagnostic location. The `.eh_frame` extents are `[0x555d0a0,0x555d14d)` and `[0x555d150,0x555d1fd)`. At `0x567d0a7` and `0x567da97`, the callers supply the owner in RSI, a tag and 20 address bytes via RDX, the previous result or literal 0x25 in CL, and an output pointer in RDI. They compare the returned word to 0x1a2.

1. Status 0x25 immediately returns tag 0x1a2 with no store through RSI.
2. Otherwise set byte +0x2a8 to one. Call `0x4524e40` through `0x64e4ea8` with code 4 and location `0x64aa4e8`, pointing to `l1/src/exchange/impl_outcome.rs` line 355, column 50. The diagnostic observes the flag and the original set size.
3. Only option tag 1 enters the 16+4 byte zero test. A nonzero address reaches `0x51d3200` with the table at +0xb78 or +0x16e8. The caller ignores its result and returns tag 0x155.
4. `0x51d3200..0x51d3423` compares all 20 bytes. Equality returns without incrementing the count. New keys allocate a first leaf or call `0x4c39500..0x4c39e9a` before incrementing table +0x10. The test follows both functions through normal return including splitting an 11-key leaf. It walks the resulting tree in order and validates key order, uniqueness, node capacities and total length.

`flagged` and `affected` name inferred logical fields. The implementation uses `BTreeSet<Address>`. The previous operation, the cause of a status, the eventual consumer of the set and meanings of other owner fields are unresolved. Input option tags cover valid Rust None and Some. The differential evaluator contracts diagnostic reporting, non-failing node allocation, and the resolved imports memcmp, memmove and memcpy. It covers initial heights zero or empty and the first root split. Deeper starting trees, allocation failure and unwinding are excluded.

## Evidence

Change types: non-ui

Test results: 2,182 comparisons passed, with 1,091 for each owner layout. Inputs include all 256 statuses, absent and zero addresses, every nonzero byte position, duplicates, insertion at each edge and all leaf sizes through 11. In 24 runs insertion allocated two nodes. Eight byte mutations changed the status test, flag value, SIMD zero mask or error tag in each copy. [records.json](records.json) retains the first changed output per mutation.

Proof of change: [samples.tsv](samples.tsv) shows the target and Rust output on the same synthetic inputs. Inputs contain the entry VA, status, initial flag, optional address and sorted preexisting keys. Outputs contain the live tag, flag, diagnostic count, each diagnostic's code, flag and pre-insertion set size, then the returned set size and keys. [compare.rs](compare.rs) consumes the inputs without the interpreted answers.

Runtime logs: [validation.txt](validation.txt) and [negative.json](negative.json). `work/exchange115/outcome.{input,target,rust}` retains the full generated streams with digests in [records.json](records.json). Default runs compare all archived records. `--save` explicitly regenerates them.

## Identity and limitations

[layout.rs](layout.rs) tests two candidate ABI layouts with a 112-byte result carrier, source-location diagnostic stand-in and an out-of-line address insertion call. Compiler options are in [identity.py](identity.py). Two object builds agreed. Each complete candidate was 173 bytes, with **153 unequal bytes** at corresponding offsets. No masks were applied. The first difference is at the prologue. The object merges the tag stores, reduces bytes with OR and lacks the target's additional local copy. Diagnostic data, helper bodies, relocations and whole-ELF placement are open. No byte window or gate change is requested. The next question is which upstream return variants lead to the 0x155 conversion in each caller.

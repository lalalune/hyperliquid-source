# RE-001 · Numeric directory entries

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis and locally compiled Rust only. [Production implementation](../../../src/node115-base/src/numeric_paths.rs) and [tests](../../../src/node115-base/tests/numeric_paths.rs).

## Path rules

The call through `0x64e1208` at `0x595a8b7` passes a null suffix and takes the last returned path if present. At `0x5a6a060` the caller supplies the five bytes `.json` from `0x93ae93`. Neither caller is counted here.

* At `0x15623e0`, the guard checks the last byte of the base when nonempty. Its assertion names `base_dir` and points to `base/src/u.rs:431:9`. The helper substitutes an empty suffix for None and formats a single slash **after** the base, even for an empty base.
* The collection at `0x1532810` consumes the tree in key order. Both paths to `0x1568570` pass owned strings. Two bcmp calls compare the prefix and suffix, each after checking the available length. The second check uses the length after removing the prefix. Empty, sign-only and negative names fail. An initial plus is allowed. Fewer than 17 remaining bytes take the short decimal loop. Longer inputs use checked multiplication and addition. The equivalent unsigned type here is u64. The target width alone does not distinguish usize.
* Sorting compares unsigned numbers directly, using insertion sort at 2 through 20 elements and ipnsort from 21. The call to `0x15331c0` collects the output strings. The fold at `0x1532490` formats prefix, decimal number and suffix with three consecutive Display placeholders. Original spellings are discarded. For example, distinct input keys `d/+01` and `d/1` produce two copies of `d/1`. No metadata or path normalization is involved.

## Byte evidence

The 641-byte root has 578 raw equal bytes. All bytes outside 16 four-byte relocation operands match. Five previously unregistered library bodies add 2,641 bytes, including the 405-byte FnMut adapter containing the filter. Twelve further bodies are rechecked. The [records](records.json) give the exact build per function, source offsets in [rebuilt.hex](rebuilt.hex), target hashes and resolved calls. Each comparison spans a complete ELF FDE and one rebuilt function. The verifier checks direct and GOT destinations, import names, both formatting strings and the assertion location. Compiler-generated LLVM suffixes on local symbols are ignored only for cross-build name comparison.

The five-unit build supplies the second collection, its fold, vector cleanup, prefix formatter and tree traversal. The six-unit build supplies the remaining comparisons. In particular, the first collection was 891 versus 859 bytes with five units and the second was 253 versus 262 with six. The six-unit traversal had different instructions at equal length. Both builds reproduce the root. No claim of a single linked match, complete formatting runtime, directory enumeration or Foundation identity follows.

## Offline replay

From the repository root with the locked allocator packages cached, use Rust 1.95.0, optimized PIC, ThinLTO and overflow checks.

```sh
p=research/work-items/RE-001-node115-foundation-paths
for rep in a b; do
    w=work/foundation-paths-$rep
    CARGO_TARGET_DIR="$PWD/$w/allocator" cargo +1.95.0 build --release --locked --offline -j2 \
        --manifest-path research/work-items/RE-001-node115-foundation-occurrences/Cargo.toml
    bash "$p/build.sh" "$w/build" "$w/allocator/release/deps"
    python3 -B "$p/verify.py" "$w/build"
done
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml --test numeric_paths
```

[Offline results](validation.txt) include malformed Unicode digits, overflow, suffix and prefix mismatches, the sort cutoff, duplicate renderings and the assertion. Each replay rejects 12 site changes, 18 altered opcodes and 86 operand redirections.

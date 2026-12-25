# RE-011 #3918 present storage frame result

Component evm, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base 500d1ed16411006a254354351ff344206266c89a.
Static ELF VAs only. Executed independent Rust on synthetic bytes.
No new dependencies or lock changes.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33 and Rust 1.95.0 run

```sh
mkdir -p work/i3918
q=research/work-items/RE-001-node115-storage-value-decode/string-frame
c=src/node115-storage-value-decode
python3 "$q/replay.py" >work/i3918/frame
diff -u "$q/comparison.txt" work/i3918/frame
sha256sum artifacts/node/115/hl-node
cargo +1.95.0 fmt --manifest-path "$c/Cargo.toml" -- --check
cargo +1.95.0 test --offline --locked --manifest-path "$c/Cargo.toml"
cargo +1.95.0 test --offline --locked --manifest-path "$c/Cargo.toml" --release
cargo +1.95.0 clippy --offline --locked --manifest-path "$c/Cargo.toml" --all-targets -- -D warnings
```

## Evidence

Change types: non-ui
Test results: [crate checks](tests.txt) with checkout prefix redacted.
Proof of change: [target instructions, table and differential](comparison.txt).
Runtime logs: [offline adapter results](comparison.txt). No captured execution.

Previously the string cursor stopped at the inner diagnostic and the
present-value adapter supported only binary markers. The new
src/node115-storage-value-decode/examples/storage_frame.rs joins these
paths. The replay requires exact prior cursor, visitor and display logs.

## Observations

After a failed UTF-8 check with length 32, 0x3152397..0x31523f6
reverses four big-endian limbs and writes zero. The wrapper branches at
0x3d481de to copy both 16-byte halves and returns zero. A valid string
instead reaches 0x431eef0 via 0x31524a6. The call at 0x431ef59
constructs an inner tag 6 at 0x30467bd, followed by outer failure 1.
Malformed strings of other lengths store inner 7 and failure 1 at
0x31525e5 and 0x31525fd.

After rendering the original slice, 0x3d48280 sends tag 7 directly to
0x3d482cd. The seven signed table entries at 0x7bc9b4 send tag 6
through the conditional release at 0x3d482b6 and read errors through
0x3d48292. All three paths store kind 4 then tag 1. The caller adds
one at 0x3d487c3 as recorded in [display](../storage-error-display/README.md).

## Implementation and comparison

The Rust adapter appends padded Base64 to string errors and delegates
binary and empty inputs to the earlier example. Python uses the extracted
diagnostics, separate frame construction, struct unpacking and standard
Base64. Both profiles matched 47 words, 2,336 errors and 218 deliberately
unsupported markers. The latter check only local dispatch. The corpus
includes every first invalid position at lengths 31 through 33 with a
256-byte suffix. All 28 single-byte table mutations failed. Four rebuilt
Rust controls changed context, kind, padding or success tag. Each broke
comparison, with counts in the log.

## Results and limitations

This validates the inferred result contract. No wrapper byte match, mask,
registration or gate requested. Native allocation, drop and unwind identity,
other markers and real database access remain open. Next compare the
UTF-8 formatter's two branches and their call targets.

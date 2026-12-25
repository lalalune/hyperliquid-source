# RE-011 #3918 storage string header and failure cursor

Component evm. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base a87624999452438fab9e7026ba2b2041187b91a5.
Static linked ELF VAs. Only independently authored Rust on synthetic
bytes was executed. No dependency or lock changes.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, Capstone
5.0.7, pyelftools 0.33 and Rust 1.95.0 run

```sh
mkdir -p work/i3918
q=research/work-items/RE-001-node115-storage-value-decode/string-cursor
c=src/node115-storage-value-decode
python3 "$q/replay.py" >work/i3918/checked
diff -u "$q/comparison.txt" work/i3918/checked
cargo +1.95.0 fmt --manifest-path "$c/Cargo.toml" -- --check
cargo +1.95.0 test --offline --locked --manifest-path "$c/Cargo.toml"
cargo +1.95.0 test --offline --release --locked --manifest-path "$c/Cargo.toml"
cargo +1.95.0 clippy --offline --locked --manifest-path "$c/Cargo.toml" --all-targets -- -D warnings
```

## Evidence

Change types: non-ui
Test results: [focused checks](tests.txt), including target rehash.
Proof of change: the previous example took only a complete payload.
The new src/node115-storage-value-decode/examples/string_cursor.rs
accepts framed bytes and retains the unconsumed suffix on failure.
Runtime logs: [static instructions and synthetic comparison](comparison.txt).
The prior visitor replay must agree exactly before cursor checks.
Repository make doctor and make verify passed on the assignment base.
The separate make catalogue-check reported stale research/catalogue/byte-coverage.json.
Shared output was left unchanged.

## Observations

Within FDE 0x3151e90..0x31526a2 the fresh branch at 0x3151eac
consumes the marker and stores pointer and remaining count at +16 and +24.
For a0..bf the low five bits reach 0x3152142 with rcx already reduced.
For d9..db the table at 0x6b0dc0 selects 0x31521f7, 0x31521c2 and
0x3152212. Partial lengths exhaust the slice via 0x31521d4 or 0x3152224.
An empty str8 header already has zero bytes after the marker.
The big-endian str16 and str32 conversions use rol and bswap.

The common unsigned subtraction at 0x3152343 fails before body stores.
On success 0x315236a and 0x315236e advance both fields before UTF-8
validation, including on type errors and invalid sequences. The
[visitor](../string-visitor/README.md) supplies the result after that point.

## Implementation and comparison

The fixture builder supplies independent header, body and trailing frames
and derives consumed counts from their sizes. The Rust example checks
the resulting pointer as well as reporting the consumed length.
2,105 distinct inputs per profile matched, covering all fixed lengths,
all seven partial variable headers, short bodies up to a declared u32
maximum, complete valid and malformed strings, 32-byte fallback,
trailing frames, missing marker and 221 out-of-domain markers.
Outside-domain None is local API behavior only. Twelve changed instructions
and five separately compiled temporary Rust mutations failed comparison.
The log gives exact mismatch counts. Debug and release output hashes agree.

## Results and limitations

No new matched window, mask, registration or gate requested. The cursor is
a semantic model. Cached markers, native object layout, unwind behavior
and whole-reader machine identity remain open. Next join these cursor
results to the outer kind-4 error with original whole-frame Base64 context.

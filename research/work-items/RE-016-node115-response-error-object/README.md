# Structured data on the response error path

Partial HL115-097, RE-016. Linux x86-64 target 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. [#5590](https://github.com/lalalune/hyperliquid-source/pull/5590) implements the input-to-output handoff after response decoding and explicitly stops before text quoting and object traversal. [#2127](https://github.com/lalalune/hyperliquid-source/pull/2127) covers the earlier decoder structure. The [Vec writer packet](../RE-009-vec-writer-serializers-115/README.md) analyzes another escape writer using the shared tables. This change connects physical object records and quoted text to the existing method's output. It reuses the existing replica JSON quote writer.

## Native entry stream

The existing error handoff supplies the optional data value to 0x173ea10 and its recursive writer 0x173edc0. The text arm at 0x173ef87..ef92 loads pointer and length from +0x10/+0x18 and calls 0x173d560. Its opening and closing quote stores are at 0x173d587 and 0x173d781. The 256-byte escape classification and lowercase hex alphabet are both checked through their actual ELF relative relocations. Short escapes, six-byte control escapes, and unescaped UTF-8 runs use those tables.

The selected coherent nonempty object has nonzero +0x30 and a nonempty live span. 0x173efd1..f019 opens a brace, takes the entry base at +8 and computes the end as base plus the +0x10 count times 104. It passes the first stored key pointer and length (+8/+16) directly to the quote writer. At 0x173f0a6..f0de the embedded value at row+24 goes to the recursive writer after the literal colon. Advancing the value pointer by 80 lands at the next 104-byte row. Later rows emit comma before the next key and the same colon and value. The coherent empty case (+0x30 and count zero) emits both braces. The final ordinary close of a nonempty span is at 0x173f181.

The public input is the admitted entry stream in storage order. No key reordering, map construction, duplicate-key policy, allocator behavior or decoder failure behavior is inferred. The old opaque object marker retains its existing stop semantics. A finite number in a nested value still returns the real already-written prefix at the prior formatting boundary.

## Reproduce offline

From the repository root, using Python 3.12, Capstone 5.0.7 and Rust:

```sh
python3.12 research/work-items/RE-016-node115-response-error-object/verify.py
python3.12 research/work-items/RE-016-node115-response-error-object/compare.py
cargo test --offline --locked --manifest-path src/node115-raw-response-translation/Cargo.toml
cargo test --offline --locked --manifest-path src/node115-replica-response-json/Cargo.toml
```

The standard Python JSON writer compares complete compact bytes for objects nested in arrays, nonlexical stored key order, all ASCII values, control escapes, Unicode and long text through the existing response entry. The fixture uses only source-built data and local static ELF reads.

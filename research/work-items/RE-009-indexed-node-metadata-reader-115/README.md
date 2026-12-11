# Decode the captured indexed NodeMetadata fields into runtime types

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Source base `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`. RE-009. The existing runtime updater takes a constructed index and an opaque metadata string. The new offline reader extracts an index and a typed NodeMetadata payload from a reader over the captured document. Existing updater callers and their data representations remain compatible.

The [variant catalogue](../RE-009-indexed-artifact-content-codec-115/README.md) identifies NodeMetadata. Its [field visitor](../RE-009-node115-node-metadata-visitor/README.md) selects hv and bh by name, or takes them in order from a two-element sequence. It stores a qword at output +0x28 and 32 bytes at +0x08..+0x27. At 0x4d517fe..0x4d5180e the numeric helper returns the unsigned arm or a nonnegative signed word. At 0x4d5175a the string helper calls 0x4ef71b0. That function tests for a lowercase 0x prefix at 0x4ef71ba. The fixed-width arm compares the remaining input length to twice the destination width at 0x4ef7224. These establish a decoded integer and fixed output width on the ordinary hex route.

The repository's actual [metadata document](../../../artifacts/node/115/node_metadata.json) (SHA-256 `9d4e9dd2f8a832ed7cff5eeba815ee5db7665d467cc49957d32b615acbcfa87e`) places this object in hvs.c.NodeMetadata alongside hvs.hyperliquid_index. The fixture reads that file unchanged and compares index 115, hv 109 and all 32 bh bytes. Other tests exercise map order, positional fields, an unsigned boundary, incorrect field counts and non-ASCII input. The document reader handles ordinary hexadecimal strings. Its error policy is source-owned. It neither authenticates signatures nor decides whether a node binary may be installed. Other indexed variants and native error-object equivalence remain open.

```sh
python3 -B research/work-items/RE-009-node115-node-metadata-visitor/verify.py
python3 -B research/work-items/RE-009-indexed-node-metadata-reader-115/verify.py
cargo test --offline --locked --manifest-path src/node-runtime/Cargo.toml --test indexed_node_metadata
```

## Review follow-up

The offline envelope reader limits document input to 64 KiB. It reads at
most one additional byte to distinguish a document at the limit from an
oversized document, then passes only an accepted buffer to the JSON parser.
This is the Rust reader's resource policy. The native evidence establishes
the width of the decoded hash. The direct `NodeMetadata` Serde projection
retains its existing interface.

A small overlong hash test reached byte 65,668 on the old head. The new
reader stops at byte 65,537 and reports the document limit. A valid document
padded to exactly the limit still parses, and the same document with one
additional whitespace byte is rejected. The focused suite went from 3
passes and 1 failure to 5 passes on Rust 1.95.0, macOS arm64. The native
verifier still checks the pinned document and all 32 decoded hash bytes.

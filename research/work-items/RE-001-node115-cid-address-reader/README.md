# Node #115 CID address reader

Foundation issue #3906, RE-001 / RE-002. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `df30355d9860d10848fe5fca8bc6efa6368f1ace`; PR #8042
supplied the wallet facade's ASCII check and its regression test.

## What the callers receive

The CID row builder at 0x155cdc2 and the two CLI wrappers at 0x5654942 and
0x5654ab1 call slot 0x64e0b88. Its RELATIVE addend points to 0x150d640.
The unwind index and decoded FDE at 0xcb1bd0 cover 0x150d640..0x150d941
(769 bytes). On success the reader returns tag zero and the 20 decoded bytes
in source order at output offsets 1 through 20. The reader records a failure
with tag one. The Rust API projects success to `[u8; 20]` and exposes local
error labels. The native error objects and their formatting remain open.

| ELF address | Observation |
| --- | --- |
| 0x150d667, 0x150d675 | A leading lowercase `0x` advances the input by two. The resulting length must be at least 40 bytes. |
| 0x150d69a..0x150d727 | The leading excess is accepted only when each character is ASCII zero. The final 40 bytes become the decode window. |
| 0x150d73c..0x150d75a | A second check against the two bytes at 0x9400ac can consume another `0x` in that window. This leaves 38 characters, too few for a successful 20-byte decode. |
| 0x150d7a2, 0x150d801 | Two RIP-relative references resolve through 0x64e0b90 to 0x5c4dab0, the registered complete `rustc-hex 2.1.0 FromHexIter::next` dependency window. |
| 0x150d7bc..0x150d807 | Each of 20 iterations must produce a byte (tag 2). One final call must report exhaustion (tag 3). |
| 0x150d80e..0x150d834 | The success stores copy the bytes without reversing them and write tag zero. |

In the success projection each of the 40 terminal bytes must be a hex digit.
The linked iterator accepts both cases. It skips four ASCII whitespace
characters, but a skipped byte leaves too few digits in this window. A plus
sign is an invalid nibble. The wallet facade retains its separate fixed-width,
prefix-required contract. A direct target edge from wallet code to this reader
has not been established.

`build_address_rows` now binds the parser to the existing CID key-before-value
loop. A separate integrated test checks both keys and all 80 output bytes for
the four mixed-case literals embedded by the CID registry initializer. Their
ELF addresses and the bytes decoded independently with Python are in
[static.json](static.json). Caller discovery and literal discovery are credited
to the [CID row packet](../RE-001-node115-shortstring-intern-cid-key/README.md),
[CLI wrapper packet](../node-runtime-cli-value-parsers-115/README.md) and
[registry reading](../bridge-contracts-and-state-layout-115/README.md).
The [vendor census](../RE-002-node115-vendor-overflow-census/README.md)
established the iterator's source match. This packet joins the caller to the
iterator and validates the resulting successful-value contract. It adds no
compiled-window or full-component identity credit.

## Offline reproduction

Run from the repository root with the authenticated node and the unmodified
crates.io `rustc-hex-2.1.0.crate` archive in the local Cargo cache. The replay
checks archive SHA-256
`3e75f6a532d0fd9f7f13144f392b6ad56a32696bfcd9c78f797f16bbb6f072d6`
and builds its published iterator with rustc 1.95.0 (59807616e). The original
node is read as data throughout.

```sh
p=research/work-items/RE-001-node115-cid-address-reader
python3 "$p/verify.py" | diff - "$p/static.json"
bash "$p/replay.sh" ~/.cargo/registry/cache/*/rustc-hex-2.1.0.crate | diff - "$p/differential.log"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-shortstring-intern/Cargo.toml
cargo +1.95.0 test --offline --locked --release --manifest-path src/node115-base/Cargo.toml --test cid_address
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml
```

The reference drives the published iterator with the target's prefix checks,
fixed-width split, 20 yields and one exhaustion check. The differential
includes every ASCII pair at three offsets, mixed case, short and long
bodies, and zero and nonzero padding. The two implementations agreed on all
50,876 comparisons (1,642 accepted). Three independently compiled mutations
of the new code changed the padding rule, prefix spelling and nibble shift.
The comparison detected all three. Nine existing CID crate tests and 33 integrated Foundation tests passed in debug.
The two focused CID address tests also passed in release. The source-level
comparison supplies independent decoding evidence. The native error
representation, exceptional paths, reader machine-code identity and
full-component denominator remain unverified.

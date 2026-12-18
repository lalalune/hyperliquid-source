# RE-001 · Issue #3906 · Paired vote support in L1Map

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. Neither captured executable ran.

## Entry and caller

The [global vote path](../RE-010-node115-exchange-global-vote/README.md)
calls `0x2dbb700` and then `0x2421da0` at `0x28b146a` and `0x28b1477`.
The caller saves the result in r15. Its two insertion arms pass r15 to
`0x2dc4330` for a 32-byte key and r15+32 to `0x2dc6e60` for a 20-byte
address. The row sizes are visible at `0x2dc4539` and `0x2dc707e`.
Two small empty maps with unit values explain the 64-byte default and the
two dangling pointers with alignment one. The integrated `VoteSupport` uses
this representation. Tests check repeated voters and isolation across proposals.

The [vote ordering key](../RE-001-node115-alt-vote-ordering/README.md) is 240
bytes. The compiler derives the vacant and occupied niche tags from this enum.
The default of an ordinary tuple of maps produced a different store order
in a 415-byte trial. A struct with derived Default matches the full entry.
The pre-existing [location edge](../RE-001-node115-loc-edge-2421f2d/README.md)
documents its bounds check.

## Qualification

The single credited FDE is `0x2421da0..0x2421f3f`. The unmodified linked
compiler output in `body.bin` agrees at 389 of 415 positions and all 387
positions outside seven four-byte relocations. CFI instructions agree and
there is no LSDA for the entry. No operands are placed.

| Offset | Target | Binding |
| --- | --- | --- |
| 143, 241 | `0x64df508` | Both GOT references resolve to the versioned import `memcpy@GLIBC_2.14` |
| 208 | `0x24ba4d0` | Deque insertion, 304-byte rows |
| 257 | `0x26d93a0` | B-tree vacant insertion with a vote action key |
| 393 | `0x5ee15f` | Entire 20-byte bounds message |
| 400 | `0x642faf0` | `base/src/l1_map/entry.rs` line 64 column 17 |
| 411 | `0x64df770` | Relative relocation to `core::option::expect_failed` at `0x1680bd0` |

The verifier reads retained linker relocations, resolves collection symbols
and checks both data objects and both GOT slots. It checks the original
compiler witnesses in [vote maps](../RE-001-node115-alt-vote-maps/) and
[deque insertions](../RE-001-node115-foundation-vecdeque-insert-variants/).
Inlining within the two collection helpers differs in this build. No callee
or twin receives credit. Original source spelling, the complete voter
semantics, transitive call graph and component identity remain open.

## Reproduction

The verifier stages the Cargo template under ignored `work/`, reuses the
[sequenced entry projection](../RE-001-i3906-a-sequenced-entry/) including
its reconstructed panic location, and keeps the default method out of line.
Only the vote key's map import is redirected to its own ordering module.
The Rust 2021 probe uses rustc 1.95.0, opt-level 3, ThinLTO, one codegen
unit, checked overflow and vendored tikv-jemallocator 0.6.0.

```sh
python3 research/work-items/RE-001-i3906-a-vote-support/verify.py
python3 -m unittest -v tests/test_foundation_a_vote_support_115.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml
python3 tools/byte_window_overlaps.py
```

The Python tests mutate every source byte, the extent, each destination,
the import and GOT, CFI, relocation list, caller edges and support offsets.

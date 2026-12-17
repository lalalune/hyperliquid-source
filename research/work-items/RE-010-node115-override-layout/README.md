# RE-010 · Two-hop override at 0x2a8ab70

Issue #3924, action-dispatch. Linux x86-64 node #115 only.
`artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `7a32e4504ae499fef7ffadd9ec3fd64f9f1b6999`. Static analysis only.

## Observations

The first call in each of the 92 central [handlers](../RE-010-node115-dispatch-admission/calls.tsv)
targets the same 741-byte FDE. The verifier rechecks the full caller
digests and call sites. At exchange +0xa18 the minimum signed word
selects the tree. Ring rows have stride 0xd0 with the target at +0xb8.
Tree values have stride 0xb8 with the target at +0xa0. Both ring probes
call 0x24cd450. Both tree traversals call through rbp after loading the
memcmp slot 0x64dfb50 at +0x58. The first miss clears the returned tag.
A second miss keeps the first target. No third lookup occurs.

## Reconstruction

The [earlier Rust candidate](../RE-010-node115-dispatch-admission/records.json)
was 728 bytes. Its complete source hash is retained in the registry's
prior candidate. The [layout projection](../../../src/action-dispatch/tests/override_lookup/native.rs)
uses a temporary copy of each lookup key and keeps the first row reference
through the second lookup. The opaque account prefix permits interior
mutation so the compiler must allow a fresh fallback load. This is a
code generation hypothesis. No original Cell field is asserted.
Compiling the resolver in a separate module with ThinLTO reproduced both
the shared return-tag store and the spilled ring-head load at +0x274.

| Function | Bytes | Raw equal | Equal outside relocations |
| --- | ---: | ---: | ---: |
| 0x2a8ab70..0x2a8ae55 | 741 | 729 | 729/729 |
| 0x24cd450..0x24cd62d | 477 | 457 | 457/457 |

Only the resolver replaces a mismatch. The VecDeque search is already
registered under rust-alloc. Its symbol is the actual destination of
both PLT32 references in the new build. The verifier also resolves the
GLOB_DAT import and checks all six GOTPCREL fields for memcmp. Placing
the eight four-byte fields with addend −4 reproduces both bodies.
The resolver frame program agrees in full. The search object has four
additional trailing zero bytes in its unwind record. No unwind metadata,
indexed fallback, external memcmp body or additional library bytes enter
the first-party count. No gate change.

## Evidence

Change types: non-ui

Test results: Both independent builds agree. The tests reject the old
extent, altered code, incorrect call or slot destinations, and changes to
the relocation offsets, kinds, symbols, widths and addends. The Rust test
checks both the production override view and the compiled projection
against 389 tree and 737 ring cases, including wrapped storage. The
[static interpreter](../RE-010-node115-override-lookups/oracle.py)
reproduces these vectors from the authenticated ELF.

Proof of change: [Raw comparisons, frame records and callers](records.json)
and [unlinked compiler output](rebuilt.hex).

Runtime logs: [Offline replay](offline.log). Dependency build warnings
and Cargo launcher output omitted. Python 3.12.3, Capstone 5.0.7,
rustc 1.95.0 and LLVM 22.1.2 on Linux x86-64.

```sh
r=research/work-items/RE-010-node115-override-layout
python3 -B "$r/verify.py" --rebuild
python3 -B -m unittest -v tests.test_action_dispatch_override_layout_115
cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test override_lookup
python3 -B research/work-items/RE-010-node115-override-lookups/oracle.py
(cd "$r" && sha256sum -c MANIFEST.sha256)
```

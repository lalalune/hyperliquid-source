# RE-010 · Typed key selection at 0x2bdb5b0

Target Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The selector spans 0x2bdb5b0 through 0x2bdb911 exclusive, with relative
jump table 0x60a080. All coordinates are linked virtual addresses.

## Reconstruction

`src/action-dispatch/src/key_selector.rs` implements selection on the
typed actions used by the three dispatch switches. The carrier presents
the 232 bytes after the tag as x86-64 words where fields are otherwise
opaque. It operates on decoded values. The existing borrowed action view
and the bodies behind the call boundaries have separate evidence.

| Paths | Count | Rebuilt operation |
|---|---:|---|
| Empty | 56 | Return an empty set with success tag 0x1a2 |
| Forward a payload | 26 | Pass the pointer at tag +8 and the unchanged context to the corresponding selector |
| Single asset | 7 | Read a dword at the observed offset and pass an owning one-element iterator to 0x2785b80 |
| Order | 1 | Pass start, end with stride 56 and context to 0x27848b0 |
| UsdSend | 1 | Collect the token and two default DEX endpoints via 0x451e890 |
| MultiSig | 1 | Load the pointer at tag +0x20 and re-enter the table |

The scalar offsets from the tag are 0x40 for Modify, 0x10 for TwapCancel
and UpdateIsolatedMargin, 0x50 for TwapOrder, 0x20 for strict top-up,
0x0c for leverage and 0x58 for a trailing stop. The seven entries have
six landing sites and one shared call. The 26 forwarded actions include
two separate entries at indices 42 and 44 calling 0x283c770.

## What matches and what remains open

All 92 table entries agree as offsets relative to the function start.
The verifier resolves 29 call sites to 28 distinct FDE starts, checks the
Rust symbols against the arm assignments and checks the table address
itself. The previous `action-dispatch-tag-tables-115/arms.tsv` constrains
the native sites. `records.json` retains both relative tables, each
selector route, references, input hashes and raw comparison offsets.
`rebuilt.hex` contains only unlinked compiler output.

The native FDE and rebuilt Rust STT_FUNC are both 865 bytes. Exactly
691 bytes agree raw. Outside the 30 four-byte PC32 or PLT32 fields,
689 of 745 bytes agree. This is **one unmatched function**. It earns
no registered byte credit. No changes were made to the masks to account
for scheduling.

All 56 other differences are in the 57 bytes starting at offset 0xe4.
In UsdSend the target calculates the set destination at reply +8 and
then stores the six words of the collector input on the stack. The
rebuild calculates the same pointer after the stores, at offset 0x119.
The verifier checks these seven instructions separately in each order.
The stack words by increasing address are 1, 0, 1, 0, 4, 0. This supports
two present zero indices and Token(0). The names and Rust iterator types
are inferred. Earlier probes that materialized an intermediate set
gave sizes 884 or 893 and an 0x50-byte frame. Both retained bodies use
0x30 bytes and build directly at reply +8. This comparison does not
establish the called functions, exception metadata or whole-module identity.

## Replay

The verifier copies the two current typed Rust modules to ignored
`work/`, takes just the market/key declarations from `checks.rs` and
the vote carrier from the dispatch-switch packet, and compiles `kroot.rs`
using rustc 1.95.0, edition 2021, optimization level 3 and checked overflow.
The harness keeps opaque calls observable. The crate tests use a separate
implementation that reports the call and arguments through the error path.
Only `--write` changes the stored comparison.

```sh
python3 research/work-items/RE-010-node115-key-selector/verify.py
python3 -m unittest -v tests.test_action_dispatch_key_selector_115
cargo test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml
cargo clippy --offline --locked --all-targets --manifest-path src/action-dispatch/Cargo.toml -- -D warnings
(cd research/work-items/RE-010-node115-key-selector && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: The release tests, Clippy and three verification tests
passed. See `validation.txt` for tool versions, base and actual results.

Proof of change: Rust exercises every arm directly and inside one and
two more MultiSig wrappers, plus ordered rows and both u32 boundaries.
Negative controls redirect both kinds of ELF reference, swap two table
entries sharing a callee and alter a field displacement, the nested
pointer, the destination calculation and each transfer input.

Runtime logs: `validation.txt` records the offline rebuild and checks.
No captured executable was run.

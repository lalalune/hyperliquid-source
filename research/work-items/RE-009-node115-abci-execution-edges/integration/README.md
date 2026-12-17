# RE-009 · #3923 block execution and archive edges

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

[The integrated replay](linux.log) uses
`915642e096846e6e41e6891b1e8e2e335051412e` with the depth guard,
archive marker pass and isolated comparisons from #11149. It retains
the active state publisher. The [input catalogue](dependency-map.json)
records the original helper paths and the scoped copies in this packet.
The earlier scripts imported a different snapshot implementation and
used tracker and vote inputs missing on main. The current dispatch
extractor decodes the selected addends. It suffices for both replays.

Use the [two original commands](../README.md#evidence) and
`cargo +1.95.0 test --offline --locked --manifest-path src/node115-abci/Cargo.toml --test block_depth`.
The Linux comparison used a separate network namespace, Rust 1.95.0,
Capstone 5.0.7 and locked dependencies. No captured executable ran.

The [independent static review](independent.log) checks 40 FDE extents,
[44 calls](calls.tsv), [operand bindings](fields.tsv) and the
[thread-local and address observations](observations.tsv). The
[15 complete comparisons](checked.tsv) include five first-party helpers
with 440 of 539 bytes raw-equal. Only distinct, previously unregistered
bodies may enter the census. For example, main already has the 540-byte
iterator at `0x37c8560`. [Seven unsuccessful comparisons](rejected.tsv)
and all 16 open callers remain outside the claimed matches. The test
covers the depth guard and the ordering and continuation of marker
callbacks. Host I/O, concurrent execution and full block equivalence remain open.

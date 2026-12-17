# Node #115 buffered RNG scheduling kernel

Independently authored MIT `no_std` Rust. It reconstructs the buffered-u32 draw,
entropy/refill selection and reseed policy field transitions observed in Linux
x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
It does not obtain entropy or implement CPU dispatch.
`RefillRequest::complete_four_block_fallback` computes the four-block refill.
On 24 emulated vectors, every one of the five native dispatch arms produced
the same words and state, so the result no longer depends on knowing which arm
ran. That is vector evidence, not a proof; provider behavior remains a separate
boundary.

`begin(&mut State, observed_epoch)` consumes a buffered u32 when available;
otherwise it returns an owned pending entropy or refill request. An entropy
request accepts a caller-supplied 32-byte seed or normal failure result.
Success stores the base budget as the remaining budget, then installs seed32
followed by sixteen zero bytes; normal entropy failure retains the old key
state and remaining budget. Both paths write the observed epoch before the
checked base-budget subtraction. Overflow therefore retains those earlier
writes: the remaining budget equals the base budget after success and keeps
its previous value after failure; the cursor is untouched.

A refill request exposes the exact policy state and native argument six.
`complete(RefillOutput)` remains available for externally supplied output.
The bounded `complete_four_block_fallback` adapter maps the 48 state bytes as
eight little-endian key words and four tail words, applies the existing
#115-bound four-block fallback, installs its advanced counter and 64 output
words, returns word zero, and leaves cursor one. It does not choose CPU
alternatives. `tests/target_refill.rs` checks it against the 24 target-derived
refill rows in `../node115-rng-refill/tests/target_emulation.tsv`
(`research/work-items/RE-001-node115-rng-refill-emulation`). That packet runs
the fallback and the `0x200`, `0x400`, `0x4000` and bit-15 arms with every
instruction executed.
Dropping a request does not synthesize output or roll back state. The probe's
arbitrary synthetic boundary fixtures are not RNG evidence.

TLS/reference lifetime, entropy provider, error-box allocation failure,
accelerated CPU paths, native layout and panic ABI remain outside this safe
logical API. The complete evidence, pre-Rust frozen expectations, compiled
mutant controls and limitations live in
`research/work-items/RE-012-rng-buffer-selection-115` and
`research/work-items/RE-001-node115-rng-fallback-compose`.
`tests/target_emulation.rs` replays 127 rows derived by interpreting the
target draw window, reseed helper and seed initializer bytes; see
`research/work-items/RE-001-node115-rng-reseed-emulation`, which also records
the corrected success-overflow remaining-budget store. `State::thread_rng(seed)`
builds the state that the #115 thread_rng initializer `0x5bb9340` stores.
`tests/target_init.rs` replays the 12 successful rows of
`research/work-items/RE-001-node115-thread-rng-init-emulation` (six fresh
states, six first draws through the TLS prologue). It also checks that its
5 failing rows stored no state.

```sh
cargo +1.95.0 build --offline --locked --manifest-path src/node115-rng-buffer-selection/Cargo.toml
cargo +1.95.0 build --lib --offline --locked --release --target x86_64-unknown-linux-gnu --manifest-path src/node115-rng-buffer-selection/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/node115-rng-buffer-selection/Cargo.toml
```

# RE-012 · Issue #3911 · Raw write timeout initialization

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `0950eb3690130d187e3066a11819e5fa925b8080`. All analysis uses
static linked virtual addresses. No captured program runs.

## What does the raw path initialize?

The [earlier greeting analysis](../RE-012-node115-greeting-write/README.md)
established the initialized 60.0 payload on automatic writes. At
`0x5ab3406` the TCP client poll tests the policy flag. The two arms
construct different suspended states.

| Path | State in client | Selector | Inactive f64 | Direct call |
| --- | --- | --- | --- | --- |
| Raw | +0x7c0 | zero at 0x5ab3471 | no store at +0x7c8 in this initializer | 0x5ab34a9 to 0x5ab5be0 |
| Automatic | +0x7a8 | zero at 0x5ab354b | 60.0 at 0x5ab3560 to +0x7b0 | 0x5ab358f to 0x5ab6ce0 |

The raw stores after the selector start at +0x7d0. In the automatic
arm +0x7c8 holds a different field. The policy forwards both words
at `0x5ab6d38..0x5ab6d41` and enters the same body at `0x5ab6d5e`.
At `0x5ab6a67` the body loads the possible override from +0x38.
A zero byte at +0x30 replaces it with 20.0 from `0x459b70`.
Both defaults therefore have the same effective deadline. This is
a storage distinction. It gives no evidence about previous contents
of the inactive word or the original Rust type.

[Stream](../../../src/net-utils/src/tcp/asynchronous.rs) preserves the
initialized pair on entry to the policy. Only the optional seconds
reach the body. Raw writes pass None directly and omit the extra store.
Tests distinguish an explicit zero and an explicit 60.0 from absence.

## Evidence and gaps

The [before](prior.json) and [after](records.json) links retain the
same [driver](../RE-012-i3911-b-lz4-dictionary/src/main.rs) and compiler
settings. The client poll shrank from 2968 to 2951 bytes, widening the
extent gap to 102 bytes against 3053. The missing 17 bytes were the
inactive raw constant and store. The policy remains 267 bytes and the
body remains 4461 against 4348. The body hash stayed identical between
the Rust links while both resolved compressor destinations moved by
16 bytes. Both records retain those destinations. Other control flow,
error handling, calls, TLS offsets and unwind equivalence remain open.
This comparison adds no byte credit, masks or windows.

Run `bash research/work-items/RE-012-i3911-b-raw-timeout/rebuild.sh` from
the root for a fresh offline link and all 182 block tests. For the prior
link use the base commit and the dictionary packet's rebuild script,
then supply its linked heap-poll to this checker with `--prior`.
Both builds use rustc 1.95.0, an edition 2021 driver, net-utils edition
2024, opt-level 3, ThinLTO, overflow checks and tikv-jemallocator 0.6.0.
The [checker](verify.py) uses GNU objdump Intel syntax, FDE bounds,
independently resolved symbols and literal reads. The [controls](../../../tests/test_transport_b_raw_timeout_115.py)
reject exchanged call destinations, a spurious raw store, missing
automatic payload, reversed selectors and wrong default. The two earlier
packet manifests track the changed active source. Their results are
unchanged. See [offline excerpts](offline.log).

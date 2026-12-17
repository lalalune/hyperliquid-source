# RE-006 #3915 · Carry live builder terms into the replacement

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [original comparison](../modify-builder/README.md) and its failing
control remain intact. This follow-up covers the successful ordinary
live-order path in `Book::modify_order` and the `Books` forwarding API.

## Target and implementation

[Static replay](static.log) reproduced the selected instructions of the
[modify trace](../modify-builder/static.log) and the three #3919 probes.
Only the tool banners differed. Before removal at 0x2c27564, the call
at 0x23e78ee clones the order, including the descriptor at +0x58.
At 0x2c275bb..0x2c275ca the miss tag and absence marker select the
absent arm. On a present hit, 0x2c27655 clones the share vector, and
the stores through 0x2c276e4 pass the fee, recipient and vector to
placement. The separate priority word is zeroed at 0x2c277b1.

The helper returns the cancelled record, so the replacement request
owns a clone of its optional builder. The regular insert path quotes
it as taker and retains it on the remainder. The old priority is not
copied. No change to cancellation, expiry timing, reduce-only checks,
owner checks or rejected inserts. This does not implement the allowed
miss branch. The separate hl-node block modifier refuses orders with
builders. Admission and persistence there remain unresolved. No new
claim for spot, linked orders, ABI, executable parity or a completion gate.

## Offline check

[Results](offline.log) cover the orderbook tree
`062f781ff53d1169be9af528b29b648152856124`, unchanged from
`16b601a8132a47f19f975e43a1a98885d90a6442` through
`fd1288c5455c00f5df9f6e4978bcc46d47eb0aef`. The original probe on the
unmodified helper lost terms in 4/6 cases. Explicit reinsertion kept all
six. The new test first failed on present fee zero. The final suite
passed both alone and with the separate perpetual cancellation change
`055a546d821258adc3d7d61cdbb7a5f8b9a23dce`. The latter combination also
passed both original probes. This run exercised the orderbook crate.

From a scratch checkout with cached dependencies and the modify evidence,
run the following on both the baseline and the correction. The original
`replay.sh rust` expects a baseline failure, so run the unchanged probe
directly to check the corrected result.

```sh
s=src/node115-orderbook
p=research/work-items/RE-006-node115-priority-level-and-books/modify-builder
export CARGO_PROFILE_TEST_DEBUG=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
cargo +1.95.0 test --locked --offline --manifest-path "$s/Cargo.toml" -- --test-threads=1
t=$s/tests/probe3915.rs
test ! -e "$t" || exit 1
trap 'rm -f "$t"' EXIT
cat "$s/tests/integration.rs" "$p/probe.rs" > "$t"
for case in modify_builder_3915 explicit_reinsertion_3915; do
  cargo +1.95.0 test --locked --offline --manifest-path "$s/Cargo.toml" --test probe3915 "$case" -- --exact --nocapture
done
```

Three separate mutations to the combined scratch copy each failed
`modify_keeps_builder_for_both_roles_and_clears_priority`. They filtered
out fee 0, reversed the replacement shares, or replaced the ordinary
append priority with `Some(7)`. All were removed before the final run.
The initial scratch build needed additional path-included source files
outside the Cargo package list. They were taken from the same upstream
tree without changing dependencies.

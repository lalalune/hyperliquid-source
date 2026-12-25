# RE-010 #3924 owned cancellation payloads

Action-dispatch on Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Base 5311bc32569b8fe19076134a0a78c31b5195a2c4. Static analysis and
execution of independent Rust only.

## Reproduce

From the repository root with rustc 1.95.0 (59807616e), Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.33, assertions enabled.

~~~bash
set -eo pipefail
p=research/work-items/RE-010-node115-schedule-cancel-source
q=$p/owned-payload
mkdir -p work
# Baseline requires the base commit in the local history.
bash "$q/baseline.sh" | diff -u "$q/before.txt" -
python3 "$q/replay.py" | diff -u "$q/trace.txt" -
for x in a b; do
    rustc -O --edition 2021 -A dead_code "$q/drop.rs" -o work/payload-$x
    work/payload-$x | diff -u "$q/observed.txt" -
    rustc --edition 2021 -A dead_code --crate-type lib -O --emit=obj "$p/cancellation-inputs/layout.rs" -o work/inputs-$x.o
done
python3 "$p/cancellation-inputs/replay.py" work/inputs-{a,b}.o | diff -u "$p/cancellation-inputs/trace.txt" -
for i in cancellation-calls market-removal; do
    python3 "$p/$i/replay.py" | diff -u "$p/$i/trace.txt" -
done
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml
for i in cancellation-inputs cancellation-calls market-removal owned-payload; do
    sha256sum -c "$p/$i/MANIFEST.sha256"
done
~~~

## Evidence

trace.txt binds five .eh_frame ranges to ELF VAs. Both 388-byte
destructors reached by market-cleanup call 0x24fc7a0 on the ring path
and 0x244b6e0 at both tree iteration sites. The ring helper visits both
spans at stride 224. In each, a 32-bit comparison at row+8 against 2
selects an extra eight bytes for both capacity fields at +56 and +96.
The tree projects the value at node+96+216*i (also seen at 0x2389ee9).
Its first capacity is at node+144+216*i before the same shift.
Both paths skip zero capacity, additionally skip 2^63 on the second
buffer, and use capacity times 8 then capacity times 32. The pointers
follow their capacities by eight bytes. See market-cleanup for the
allocator slot binding. Fifteen one-bit instruction changes are rejected.

## Implementation and comparison

Previously Payload in src/action-dispatch/src/accounts/cancellation_inputs.rs
was 27 copyable words with no destructor. The decoded Additional now owns
both buffers. PayloadFields and Payload are layout hypotheses informed by
RE-001-node115-p06-l1map-readers, with the opaque tail inside the shared
fields. Neither the element meanings nor the leading option type are
established. No raw bytes are cast into Rust ownership.

observed.txt records two matching builds' field offsets and System
deallocation requests. Empty but reserved vectors test capacity versus
length. Rows 0 through 3 cover absent, present empty and allocated blocks.
In both the split ring and reverse-inserted tree the sizes are 8, 16, 64,
24, 96 before freeing respectively 4*224 or the 2480-byte leaf.
Empty containers give no frees. The recorder observes sizes only.
The previous iterator replay stays at 434 versus 433 bytes, with no
new aligned comparison, masks, registration or gate. No node execution.

The base locked test stopped because node115-action-enum-variant-matchers
already requires node115-msgpack-number-identifier in its manifest but the
action-dispatch lock omitted it. Running cargo metadata --offline
--manifest-path src/action-dispatch/Cargo.toml --format-version 1 added
only that local package and edge. No manifest or registry version changed.

## Results and limitations

The live source pins remain in the three sibling packets. See tests.log
for the locked suite. The payload evidence covers ordinary destruction,
not unwinding, allocator implementation or the full dispatch graph.
Next recover the +0 allocation and field destruction order in Orders.

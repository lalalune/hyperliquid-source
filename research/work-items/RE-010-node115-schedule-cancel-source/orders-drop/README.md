# RE-010 #3924 destruction order of a removed Orders value

Action-dispatch, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT, Rust sysroot MIT OR Apache-2.0. Base
979e54f1087face16d2e4af454ebde601b97900f. Offline static comparison and
independent Rust execution. No captured execution.

## Reproduce

Repository root, rustc 1.95.0 (59807616e), Python 3.12.3 with assertions,
Capstone 5.0.7 and pyelftools 0.33. The baseline needs the base commit.
build.sh compiles the live cancellation_inputs.rs plus retain.rs in an
isolated rlib. It uses the market-cleanup ThinLTO profile, four codegen
units, checked overflow and the same pinned RE-002 allocator prefix.

~~~bash
set -eo pipefail
p=research/work-items/RE-010-node115-schedule-cancel-source
q=$p/orders-drop
bash "$q/before.sh" | diff -u "$q/before.txt" -
bash "$q/observe.sh" | diff -u "$q/observed.txt" -
python3 "$q/replay.py" "$(bash "$q/build.sh")" "$(bash "$q/build.sh")" | diff -u "$q/trace.txt" -
for i in cancellation-calls market-removal owned-payload; do
    python3 "$p/$i/replay.py" | diff -u "$p/$i/trace.txt" -
done
for x in a b; do
    rustc -O --edition 2021 -A dead_code "$p/owned-payload/drop.rs" -o work/payload-$x
    work/payload-$x | diff -u "$p/owned-payload/observed.txt" -
    rustc --edition 2021 -A dead_code --crate-type lib -O --emit=obj "$p/cancellation-inputs/layout.rs" -o work/inputs-$x.o
done
python3 "$p/cancellation-inputs/replay.py" work/inputs-{a,b}.o | diff -u "$p/cancellation-inputs/trace.txt" -
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test cancellation_inputs --test cancellation_calls --test market_removal --test market_users --test market_visitors --test scheduled_expiry
for i in cancellation-inputs cancellation-calls market-removal owned-payload orders-drop; do
    sha256sum -c "$p/$i/MANIFEST.sha256"
done
~~~

## Evidence

trace.txt retains the direct calls at ELF VAs 0x23e3623 and 0x23e3ae3,
both full FDEs, compiled object bytes, relocation records, disassembly
and two-build results. Each calls 0x24722c0 on +64, conditionally releases
the allocation at +8 with size eight times the capacity at +0, then
transfers to the additional collection at +32. The landing path also
checks capacity before cleaning the additional collection. The 104-byte
index leaf size comes from 0x24722ea. See owned-payload for the two inner
buffers and the 224-byte row stride.

## Implementation and comparison

src/action-dispatch/src/accounts/cancellation_inputs.rs now declares
indices first for destruction. A VecDeque of words models the allocation
formerly represented as four opaque words. Its exact container and element
meaning remain inferred. The Rust layout is compiler-specific. retain.rs
checks the offsets 64, 0 and 32 and both 88-byte extents at compile time.
The previous outer comparison used a separate surrogate. Here the input is
the live type that OrderIndex removes, compiled outside the full Cargo build.

before.txt and observed.txt use the sibling System allocation recorder.
The baseline carries a capacity marker in the unowned prefix. Three of four
cases differed. With one index and five reserved words, the baseline freed
16, 64, 224, 104 bytes. The new code frees 104, 40, 16, 64, 224.
No-index and zero-capacity controls isolate each conditional release.
tests.log summarizes 17 passing tests including replacement and demotion.

| ELF VA | Unplaced | Placed | Bit changes rejected |
| --- | ---: | ---: | ---: |
| 0x243a250 | 86/112 | 112/112 | 112 |
| 0x243a2c0 | 85/112 | 112/112 | 112 |

The replay uses S + A - P for PLT32, substituting the GOT slot for
GOTPCREL. All addends are -4. No masks. Function destinations are
conditional bindings at the observed sites. Both slots have verified
RELATIVE addends. A single compiled symbol serves both target copies.

## Results and limitations

No new registry credit or gate. The index symbol preserves the earlier
unplaced hash and market-cleanup's 14-byte placed discrepancy. Additional
now measures 533 bytes versus both 388-byte targets, compared with 568
in the older standalone surrogate. No aligned claim for unequal extents.
Exception tables, precise element types and allocator internals remain open.
Next isolate VecDeque drop in the live specialization and compare its
separate call against 0x24fc7a0 without forcing instruction placement.

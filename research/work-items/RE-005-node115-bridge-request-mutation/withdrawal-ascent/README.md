# RE-005 #3917 bridge withdrawal tree ascent

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base a3af548d81c615cadb4af87a9acc7347c47d1c28. From repository root

~~~sh
d=research/work-items/RE-005-node115-bridge-request-mutation/withdrawal-ascent
rustc -V
cargo -V
python3 "$d"/replay.py
for profile in '' --release; do
cargo test --locked --offline --manifest-path src/bridge/Cargo.toml $profile -- --test-threads=1 2>/dev/null |sed -E 's/finished in [0-9.]+s/finished/; /^$/d'
test ${PIPESTATUS[0]} = 0
done
(cd "$d" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

- Change types: non-ui
- Proof of change: src/bridge/src/state.rs now accepts synthetic tree images via take_with_tree_cleanup where take_with_cleanup stops at positive height. The input map uses opaque identifiers. No address is dereferenced.
- Test results: src/bridge/tests/withdrawal_selection.rs and the other integration suites passed all 23 cases in debug and release with src/bridge/Cargo.lock. Each profile matched 64/64 callback pairs over four height-two images against a separate forward cursor model. Replay rejects 44 new instruction bit flips.
- Runtime logs: offline.log carries VA bytes, fixture traces, tools and results. Replay reuses the sibling withdrawal-leaves decoder and its checks. That packet contains the complete six FDE listings and release GOT relocation. Static only, no captured execution.

## Observations and inference

In 0x3909ff0, first descent at 0x390a140 follows offset 16.
On exhaustion 0x390a1c0 reads the parent at zero, then the parent
edge index at +8. The child is released before comparing the index
against the parent's 16-bit count at +10. Unsigned greater or equal
repeats the climb. Otherwise 0x390a048 selects the next child at
24 + index times eight and descends left. At remaining zero the
0x390a0d0 loop and 0x390a108 release the right spine through root.

Replay pins corresponding offsets and branches for 0x3909890,
0x39114d0 and 0x3911120 as well. Both first fields use parent
offset 352, both second fields use zero. Index and count sit eight
and six bytes before child storage. For disjoint valid trees with
accurate lengths this implies left-to-right postorder after dropping
all handles. Rust walks recursively while replay advances 71 handles
using parent edges, including the separator at the root. The final
callback releases the wrapping row buffer.

## Limits

Corrupt parent, index, child, count, height and descriptor length are
fixture stops only. Recursion is bounded assuming at least two children
per internal node and a u64 total. No claim about invalid target memory,
allocator semantics, panic paths, compiled Rust comparison, registration
or gate. Next resolve the selected tree case before cleanup at the
second descriptor of a matching slot.

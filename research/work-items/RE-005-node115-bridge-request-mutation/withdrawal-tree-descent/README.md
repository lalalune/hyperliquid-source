# RE-005 #3917 bridge nested withdrawal tree descent

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 859f920e311199e615d40668edfdafb9dc1d05a4. From repository root with
Rust 1.95.0 selected, Python 3.12, Capstone 5.0.7 and GNU readelf 2.42

~~~sh
d=research/work-items/RE-005-node115-bridge-request-mutation/withdrawal-tree-descent
RUSTUP_TOOLCHAIN=1.95.0 python3 "$d/replay.py" > /tmp/tree.log && cmp /tmp/tree.log "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

- Change types: non-ui
- Proof of change: after outer removal a tree descriptor previously stopped at Tree. WithdrawalRows::take_tree_result in src/bridge/src/state.rs now follows the search path and feeds the selected value through the same second descriptor and defined result words as the flat path. Existing flat entry points retain their storage contract.
- Test results: 42 locked offline bridge integration tests passed per profile including four new tests in src/bridge/tests/withdrawal_tree_lookup.rs. Replay includes withdrawal-no-voter and withdrawal-selection checks and rejects 42 additional one-bit instruction edits. make verify passed on the base, catalogue-check exited 2 with Stale catalogue: README.md. No shared files changed.
- Runtime logs: offline.log gives source hashes, static bytes, FDEs, offline Rust results and traces. No captured execution. Prior input lists remain historical.

## Observations

The two calls from 0x44d7e54 and its sibling site are recorded in
withdrawal-selection with both full wrapper listings. At 0x368a091
the first wrapper uses the same search FDE as withdrawal-lookup-pairs
under RE-005-node115-bridge-request-abi-layout. The query begins at
removed image +8. memcmp via 0x64dfb50 examines twenty address bytes,
then SETA and SBB order unsigned words on an address tie. The four
padding bytes are ignored. At 0x368997f the other wrapper scans inline,
comparing all 32 bytes against removed image +33 via the same GOT slot.

In both scans the node count is a u16 at +0x42a. Keys begin at +0x2c0
with stride 32. A greater query advances the index. A smaller query or
end selects edge +0x430 + 8*i if height permits descent. Otherwise the
first wrapper receives tag one from the helper and the second jumps to
0x3689f3b, both producing a miss. A null root misses before descent.
Equality at any height selects node + 64*i via a shifted returned index
or an incremented R15. The second descriptor is another 32 bytes in.
The key area follows eleven 64-byte values. The twelve child lanes
follow the aligned leaf header. ELF text file offset is VA minus 4096.

## Limits

The fixtures isolate paths, including sparse synthetic nodes and unused
descriptor counts. Each side sweeps 2817 queries across eleven slots with
alternating empty, flat nonempty and NoVoter stops. Additional cases cover
unsigned ties, address priority, padding, the final edge, two descents and
removal on errors. Bounds, missing images and cycles are local fixture
errors. The model assumes valid ordering and valid selected descriptors.
Tests use static expectations. No native differential, byte claim or
gate proposed. Next trace repeated search and release of these enclosing
trees, including internal values and the terminal ancestor chain.

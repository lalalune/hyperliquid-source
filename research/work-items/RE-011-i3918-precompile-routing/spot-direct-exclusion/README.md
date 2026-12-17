# RE-011 #3918 direct 0x0808 exclusion and local book

Component evm, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ca6c1a66b31c48a2c9875894f94f26e1e4e9d29d.

## Reproduce

At this packet revision from repository root with the logged tools and
locked offline dependencies, run only the reconstructed code.

```sh
p=research/work-items/RE-011-i3918-precompile-routing
q=$p/spot-direct-exclusion
bash "$q/replay.sh" >work/direct.log && diff -u "$q/offline.log" work/direct.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

For before.log use a separate base checkout with work/ present and
the absolute packet path for q. The included fixture functions are
unchanged between revisions.

```sh
cargo build -q --locked --offline --manifest-path src/evm/Cargo.toml
rustc --edition=2021 "$q/oracle.rs" -L dependency=src/evm/target/debug/deps --extern evm=src/evm/target/debug/libevm.rlib -o work/evbase
python3 "$p/spot-book-median/vectors.py" | work/evbase
```

## Evidence

Change types: non-ui
Test results: offline.log records 26 tests per debug and release build, admission and context regressions and the new ABI comparison. The older context oracle warns about its unused run function.
Proof of change: src/evm/src/precompiles.rs routes both snapshot callers before dense projection. src/evm/tests/spot_dense.rs checks a second-level hit, changed key, unavailable books, encoded resolution and gas ordering.
Runtime logs: before.log records 65536 mismatches. offline.log records zero across 32768 signed-level and stored-price triples times two adapters per build. Input hashes, versions, ELF VA excerpts, relocations and FDEs are included.

## Observation and inference

The call at 0x38e387a via 0x64e4e90 enters 0x3c11570. Following
the spot vector and unsigned tree comparisons, equality branches at
0x3c115f3 to 0x3c1184d, skipping even the reverse count load at
0x3c11610. The book bound still guards a 288-byte stride and the
call through 0x64e9558 to 0x38d2790. See ../spot-exclusion-tree
for edge arithmetic and ../spot-book-median for the independent
NEG/CMOVS and AND/XOR median trace used here. Alternating direct
indices have a matching root key and unavailable token, reverse and
pair arrays. Only the reached fields must be available. No native
fault semantics inferred from missing bytes.

Encoded IDs still require resolution. Misses still project dense maps.
Next resolve empty and singleton map exits. No target execution,
compiled comparison, masks, registration or gate credit.

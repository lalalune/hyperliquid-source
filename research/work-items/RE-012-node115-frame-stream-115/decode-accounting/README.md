# RE-012 #3911 | Which lengths survive an input LZ4 transform?

Transport on Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 54c4f519809f9e7a1abfc5ca6f993586f4aeef36.
Independent Rust in src/node115-frame-stream/src/lib.rs and tests/accounting.rs.

## Evidence

static.log gives ELF VAs (.text offset VA minus 4096), bytes, three
readelf FDEs and both RIP slot relocations. In the RPC poll the plain
branch at 0x5ab57ab bypasses decode. Slot 0x64e7790 resolves to 0x477f8c0.
The sentinel at 0x5ab57eb takes the error return without accounting.
Success loads result word three into r14 and saves original body length
from +0x70. At 0x5ab594e these enter rsi and rdx through 0x64e7798.
At 0x47855db..0x47855f2 the reporter adds those values and increments
one count before the sampling call. Interpreted as actual decoded length,
size-prefixed encoded length and operations, consistent with the existing
net-utils async reader. The new reader exposes these deltas once per
frame as a retained snapshot. Shared atomics and timing remain outside it.

## Reproduce from root

Copy tests/accounting.rs alone onto the base for the missing API diagnostics
in before.log (cargo command below with --test accounting). With both files:

```sh
p=research/work-items/RE-012-node115-frame-stream-115
python3 $p/decode-accounting/replay.py
rustc +1.95.0 -V; python3 -V; readelf -v | head -1
python3 $p/verify.py --controls
python3 research/work-items/RE-012-node115-listener-limit-binding/verify.py
for crate in frame-stream listener-prefix; do
for opt in '' --release; do
cargo +1.95.0 test --locked --offline --manifest-path src/node115-$crate/Cargo.toml $opt -- --test-threads=1
done
done
make verify catalogue-check
```

tests.log records 15 frame and 8 listener tests per profile with checkout
prefix removed. All twelve splits yield (2,7,1) for capacity six.
Empty output still counts. Three local byte mutations rejected (inverted
branch, capacity substitution, decrement). Existing listener source hash
refreshed after replay. No lock changes, captured execution, compiled
comparison, masks, whole-helper closure or gate. Next trace sender accounting
relative to the outer length conversion.

# RE-009 #3923 · Exchange reserve accumulator and moving average writers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ABCI upper partition, source baseline `018974e7d0`. Which field owns
0x4daa150 and which writer pair does its map dispatch to?

## Observations

The two Exchange FDEs 0x5480950 and 0x5481900 call 0x5676f80 at
0x5481328 and 0x54822d8. This existing field writer references
`reserve_accumulators` at 0x5676f91, calls the string writer at 0x5676fa3
and **tail jumps** at 0x5676fbc to 0x4daa150. A direct-call search misses it.
The key instruction is a reference in the parent and is outside the credit.

The map writer constructs the tree or ring iterator. At 0x4daa1c5 the
index is multiplied by five with LEA and then shifted left four bits.
The 80-byte row has an unsigned key and a 72-byte value. The call at
0x4daa22b reaches 0x52ca490. It writes pairs (marker 0x92) and calls
0x531f560 and 0x53206b0 for the two unsigned key paths. Its direct and
buffered value destinations are 0x58de5a0 and 0x58de950. Both are rebuilt.

The direct value writer reads unsigned words at +0x30 and +0x38 for
`spot` and `order_ntl`, a double at +0x40 for `max_px`, then serializes
`ema` from the row value base. Both value writers reach the corresponding
compiled and native EMA writers in this packet. EMA has three doubles
(`num`, `denom`, `decay_duration`), a nullable `last_sample_time` at +0x20
and an unsigned `n_samples` at +0x18. A zero dword selects the nil writer
(0xc0). The other path calls a 337-byte collect_str specialization.

## Comparison

| Native VA | Rust model | Full FDE | Raw equal | Equal outside RELA |
|---|---|---:|---:|---:|
| 0x4daa150 | Accumulators | 233 | 229 | 229/229 |
| 0x58de5a0 | Reserve | 457 | 401 | 401/401 |
| 0x58de950 | Reserve buffered | 877 | 831 | 821/821 |
| 0x4d76e60 | Average | 558 | 498 | 486/486 |
| 0x4d769a0 | Average buffered | 1215 | 1151 | 1135/1135 |
| Total | | 3340 | 3110 | 3072/3072 |

Five relocation-qualified FDEs, zero raw-equal and zero unmatched.
Only the two EMA FDEs (1,773 bytes) are newly registered. At rebase onto
`c251e51a16`, the map was already registered as `node115-dcopy-4daa150`
and both Reserve writers in `fp-exchange.json`. Their existing registrations
are preserved; these three comparisons provide supporting evidence only.
[Independent Rust](probe/src/main.rs) instantiates the wave 12 L1Map
iterator and rmp-serde. Transparent wire newtypes reproduce the deferred
loads of the two notionals and decay duration. With plain primitives,
the two Reserve functions measured 446 and 901 bytes. Without the buffered
Average function pointer the compiler omitted the return register move,
giving 1212 bytes. The pointer keeps the call ABI visible.

[verify.py](verify.py) uses a private instance of the preceding
[state map comparator](../RE-009-node115-abci-high-state-maps/verify.py)
with this packet's sizes and roles. It decodes native .eh_frame and linked
STT_FUNC bounds. Each of the 67 four-byte fields in [records.json](records.json)
must have a corresponding ELF RELA entry with S+A+4 equal to the decoded
destination. PC32 loads reference the same key contents. PLT32 direct
calls are checked on both sides, including the 22 reserve sites, the
0xcb and byte-swap double writer, separate timestamp and nil paths, and
the two nested EMA bodies. The compiler outlines pair emission in a
closure called twice. The native sequence inlines that dispatch. The
comparator checks ordered calls through each form. No helper is credited
from a masked copy.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, pyelftools 0.33,
Capstone 5.0.7, rustc 1.95.0 and a C toolchain for jemalloc, run

```sh
p=research/work-items/RE-009-node115-abci-high-reserve-accumulators
python3 -Bu "$p/verify.py"
CARGO_HOME="$(mktemp -d)" CARGO_TARGET_DIR="$PWD/work/reserve-tests" cargo +1.95.0 test --offline --locked --manifest-path "$p/probe/Cargo.toml"
python3 -m unittest -v tests.test_abci_high_reserve_accumulators_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Offline log](offline.log) covers two independent empty-home builds,
6,680 rejected byte mutations and 134 rejected same-kind redirects.
The profile uses edition 2021, opt-level 3, ThinLTO, 16 codegen units,
overflow checks, tikv-jemallocator 0.6.0 and --emit-relocs.
Tests exercise empty and present timestamps, negative zero, integer
boundaries and field order. No captured program is executed.

The Rust type names, units and chrono type are inferred. Timestamp formatting,
allocator and sequence helper identity, unwind and global data placement
remain open. No gate change. Next compare the two unsigned tuple element
helpers with the key path selected by 0x52ca490.

# RE-010 #3914 decoded tracker nonce capacity

Component l1-shared, Linux x86-64 node #115, artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7f21f18d2f99514a8d8d5c84635931ecb883bada. Independent Rust in
src/node115-agent-erase-state/nonce.rs and nonce/window.rs, unchanged Cargo.lock.

## Observations and interpretation

The parent packet covers compiled wrapper identity. Previously the decoded
tracker required a caller-provided table even for the production policy.
Counters::admit_115 binds this path to the 19 target addresses. The older
parameterized method remains available for existing callers.

static.log includes complete VA disassembly of five readelf FDEs with bytes,
RELA destinations and both SIMD operands for each comparison. At 0x2c766f3
RDX survives in R12, while 0x2c7671f forwards RCX to the row helper
(0x64e7ee8 -> 0x3be7e80). At 0x2c76743 R12 becomes RCX for the wrapper
(0x64e7ef0 -> 0x4228310), with R9 zero. The wrapper short circuits two
eight-address predicates through slots 0x64e5ae8 and 0x64e6a80, followed
by three inline comparisons. Each movd zero extends the final four bytes
so the corresponding constant must have twelve zero high bytes. The other
operand covers bytes 0..16. AND and a full 0xffff mask require both matches.
The resulting flag feeds both the check (0x422809e..0x42280bb) and trim
(0x4228439..0x4228452). Both select 400 on membership and 100 otherwise.

## Offline replay from repository root

Python 3.12.3, Capstone 5.0.7, GNU readelf 2.42, rustc 1.95.0 (59807616e).
The parser uses fixed section offsets for this digest only (.text VA minus
0x1000, .rodata and .rela.dyn identity offsets).

```sh
p=research/work-items/RE-010-node115-nonce-admit-wrapper-identity/tracker-window
s=src/node115-agent-erase-state
python3 "$p/read.py" | diff -u "$p/static.log" -
cargo test --locked --offline --features tracker --manifest-path "$s/Cargo.toml"
cargo test --locked --offline --release --features tracker --manifest-path "$s/Cargo.toml"
```

The test crosses each member with all 160 single-bit corruptions as row keys.
Insertion at 402 keeps 3..=402. Switching policy on the same row makes
302 fail against floor 303 before duplicate detection. Success at 403
retains 304..=403. This exercises 3,040 transitions per profile, including
key tails. The literal check independently compares all 380 policy bytes.
No captured execution, masks, new compiler identity, new registration or
gate requested. Physical map layout, allocator behavior, pending admission
and other callers remain outside this result. Next trace row creation and
ordering through 0x3be7e80 against decoded tracker storage.

tests.log retains both runs (22 passed per profile, zero failures), with
compilation paths omitted. Static replay diff was empty.

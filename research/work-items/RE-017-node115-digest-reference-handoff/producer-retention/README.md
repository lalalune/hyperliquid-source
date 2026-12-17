# RE-009 #3923 ABCI pending producer and height retention

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
base 8712e668ad0154a205b3eb0d3e1aa43d260f3353. Static only.

## Evidence

Change types: non-ui
Proof of change: before.log shows missing PendingProducer on base using
cargo test --offline --locked --manifest-path src/node115-digest-reference-handoff/Cargo.toml --test producer
with tests/producer.rs added. timer.rs now connects selected producer
output to pending storage and the height map used by replay.
Runtime logs: offline.log records tool versions, ELF VA bytes and test
results with checkout path and trailing whitespace removed. first-pass.log
retains the initial single-order case digest.
Test results: run from root
`bash research/work-items/RE-017-node115-digest-reference-handoff/producer-retention/check.sh`.
8,640 producer comparisons, 23 additional mutation controls, 69,498
pending updates, 105 two-pass cases, 31 tests per profile and Clippy passed.

## Mapping and counterexamples

0x5afa3d4 returns a vector via stack +0x60. The producer advances by
104 bytes. Its cursor points one record ahead, so -0x60 is byte eight,
tested for 0x8000000000000001 before the -0x68 key load. At 0x5afa498
unsigned cmova updates tracker +0x80. The call at 0x5afa4cb uses the
original key, pending +0x60 and the clock from state +0x60. The equality
with state +0x10 writes a full word 1 at tracker +0x90, with no clearing
on a miss. 0x5afa4e1 subtracts 50000 from the record key, selecting zero
on borrow. 0x5376fc0 splits tracker +0x18 and the two stores ending at
0x5376ff4 install the returned suffix. The caller releases the auxiliary
vector on the nonempty allocation path and advances at 0x5afa539.

The Rust integration test starts with maximum watermark and ends the
active records at 50005. Height 4 stays pending but loses its selected
entry. Height 5 survives and reaches comparison. A mismatch there leaves
the later 50005 sink row intact. Using the maximum as cutoff would remove
both. Synthetic stop rows precede ignored data. Validation failure leaves
the local watermark intact, deliberately deferring its write until after
validation. No native error behavior inferred.

The independent Python oracle uses 80-byte synthetic ring slots, segment
selection, unsigned lower bound, and suffix copies. The Rust harness uses
logical owned height maps. Cases cover every initial head for each key set,
two record orders, six stop positions, three state keys and three initial
watermarks across ten boundary inputs. Compare consumed length, maximum,
word, retained and pending keys, all sink pairs and missing comparisons.
The caller test separately checks mismatch. Existing tree evidence covers
selected leaf and demotion paths. General valid ordered split semantics,
normal helper returns, stable state and successful allocation are premises.
Prefix auxiliary calculations, initial row generation by 0x5373e40,
real reachability, full tree identity and byte equivalence remain open.
No registration or full gate requested. Next trace which 0x5373e40
outputs can populate the selected rows before this producer loop.

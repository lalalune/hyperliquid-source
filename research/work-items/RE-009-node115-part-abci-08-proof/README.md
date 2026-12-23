# RE-009 #3923 · Node #115 checkpoint through Ctx

Worker part-abci-08, abci. Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `2d65fbbc2e27abef5b81df19bac953bd982b7eb6`. Tested source SHA-256
`c18f2f030568a798f09a00ebee45ee9e518fd76e2c7a6808ba8a8085e1984643`
for src/node115-context-encoder/src/checkpoint.rs and
`86d6353aade5e74e3b81e52fed74e839039a11fe31dcb82bbf482c0b0ce86924`
for tests/checkpoint.rs in that crate.

## Gap and result

The std-only crate had one library unit with a typed successful Ctx encoder
and timestamp formatter. Its frozen_cases.rs covered 32 standalone messages
and two profile checks. The existing RE-009-node115-checkpoint-to-root-slots
packet identifies the enclosing writers. The missing link here was producing
the actual nested wire fragment in Rust. The new checkpoint_through_context
API prepends enclosing headers and keys to the output of the original 13-field
writer. No new dependencies. The fragment ends immediately after mac.

## Static observations

offline.log gives seven .eh_frame ranges and body hashes, selected Capstone
disassembly and four successful caller paths. verify.py reads FDEs from the
authenticated ELF and checks complete linear instruction partitions for
these ranges. Its branch walk is restricted to the caller prefixes. It assumes
a stable canonical writer byte at +11 and successful helpers (2 for primitives,
0x8000000000000004 for Ctx). Both callers take the state pointer through
[r15] and pass it unchanged in rsi, with the writer in rdx, to 0x4d93030
at 0x5480ac7 and 0x5481a77. Their sequence paths next form r15+0x7c0 and
r15+0x1330 respectively. The first verifier draft incorrectly expected scl
as the next map key and failed. The three bytes at 0x92936d are cls.
The adjacent scl bytes start three bytes later.

Calls to 0x57ce100 or 0x57ceba0 supply counts 1, 59 and 17.
The threshold comparisons and marker helper 0x57d0b20 distinguish fixed
headers from map16/array16, with rol bx,8 before the word store.
Map keys come from RIP-relative literals passed to 0x57cf860.
The inferred map framing occupies 26 bytes, the sequence framing 7.
The verifier applies these header rules to extracted operands and joins
them to digest-pinned RE-009-ctx-encoder-115 frozen expectations.
It compiles the actual library as an rlib with rustc +1.95.0 --edition=2024
-O, links the probe with --extern and compares every byte of 32 fragments (6006 bytes).
Changing one actual operand at 0x54809f7 in a private caller copy from
59 to 58 changes the decoded map header for all 16 map cases while the
sequence path still agrees. The new Rust tests also check the upper nanos
boundary and rejection in the second timestamp.

## Evidence

Change types: non-ui

Test results: make doctor and make verify passed on the base. Replay from
the repository root with a materialized target and work/ directory.

```sh
p=research/work-items/RE-009-node115-part-abci-08-proof
python3 -B "$p/verify.py" > work/08-replay.log
cmp "$p/offline.log" work/08-replay.log
cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-context-encoder/Cargo.toml
python3 -B -m unittest discover -s tests -p test_node115_context_encoder.py -v
rustfmt +1.95.0 --edition 2024 --check src/node115-context-encoder/{src/checkpoint.rs,tests/checkpoint.rs}
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: tests.log records 36 Rust and 6 Python passes, including
regeneration of the prior Ctx evidence. offline.log includes tool versions,
raw operands and the negative control. No captured code was executed.
Boat's upstream sync failed on an unrelated owners.tsv.gz LFS object.
Untracked owner files were left untouched. Full-suite and integration
checks are deferred to the reviewer.

## Limits

The API deliberately leaves 16 Locus and 58 Exchange fields unwritten.
This establishes neither a complete checkpoint nor a state-root hash.
The success predicates and helper semantics are static interpretations.
No runtime differential, allocation/error ABI, source layout or compiler
identity claim. Both caller starts already have catalogue windows.
No new byte registration or gate credit requested.

An initial lib.rs edit failed make verify because the earlier Ctx packet
pins that file. It was restored byte-for-byte. The standalone checkpoint.rs
module uses the public encode function and is included by path in the Cargo
integration test and replay probe. It is not re-exported by the pinned crate.
It buffers the Ctx body separately and makes no claim about allocation order.

# RE-008 · #3926 · RPC block store wrapper

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `0a2e8d25a`. Scope is `0x4fbb300..0x4fbb4b5`. This is the
block sibling of the [transaction wrapper](../RE-008-node115-consensus-identity-batch-4/README.md).
The smaller admission body at 0x2786870 is still open.

## Reproduce

From repository root, Python 3.12.3, Capstone 5.0.7 and rustc 1.95.0
(59807616e, LLVM 22.1.2). Use an offline Cargo cache containing the
batch 4 lockfile dependencies. This capture used CARGO_HOME=/usr/local/cargo
for the comparison build.

```bash
P=research/work-items/RE-008-node115-consensus-identity-batch-5
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B "$P/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
make catalogue && make verify test catalogue-check
```

## Evidence

Change types: non-ui

Test results: [Offline log](validation.txt) includes two fresh builds, full
key and value movement, ownership under unwind, guard release and sampler
ordering. Cargo output is limited to warning counts and test results.

Proof of change: [Records](records.json) retain the raw comparison, object
and source hashes, ordered bindings and compiler arguments.
[Object section](rebuilt.hex) is the Rust function before relocation.

Runtime logs: [Rust tests and static comparison](validation.txt).
No node execution. The comparison shared library is never loaded.

## Observations

The [RPC FIFO packet](../RE-010-node115-rpc-store-fifo/README.md) associates
this lock with the block mutation at 0x57e6d40. Under the lock, two 16-byte
loads copy the entire key. The GOT slot 0x64df508 is a GLOB_DAT reference
to memcpy. Its length is 0x178. The call at 0x4fbb3b6 uses lock+8 and the two
stack copies. Location 0x649fa08 gives node/src/consensus/rpc.rs at 172:83.
Both normal and post-transfer exceptional paths free the allocation with
size 0x178 and flags zero before unlock. Earlier failures call 0x4f2d710
with the owned pointer. Clocks, lock slow paths and post-release flag
and argument agree with the transaction wrapper.

## Reconstruction and limits

[Block code](../../../src/node115-consensus/src/rpc_block.rs) uses a boxed
value and the same timed guard as the transaction wrapper. The
[probe](root.rs) keeps the insertion boundary opaque and takes mutable
references to the owned arguments. A read-only payload boundary instead
allowed the compiler to reuse the heap pointer and gave a 409-byte body.
[Probe backend](backend.rs) supplies the size and destruction requirement,
with no claim to the inner block layout or actual sampling algorithm.
[Allocator imports](allocator.rs) model the observed ABI. No new runtime
dependency. The compiler sees whitespace for the observed caller Location.

[Verification](verify.py) reads rustc's unmodified saved ThinLTO object.
367/437 positions agree raw. All 361 positions outside the 19 four-byte
RELA displacements agree. Applying S + A - P at the recorded placements
reproduces all 437 bytes. Changes to copy and free sizes, lock operations,
flag or sample argument fail masked comparison. Each displaced edge fails
full prediction. Helper equivalence, original compiler flags and whole
ELF identity remain open. No gate change.

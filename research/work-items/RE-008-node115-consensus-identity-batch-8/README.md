# RE-008 · #3926 · RPC handle prefix collector

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `2f27b59d9`. The [lookup-prefix packet](../RE-001-node115-rpc-lookup-prefix/README.md)
established the local relation. This batch asks whether Rust can reproduce
the complete collector at ELF VA 0x5b9cab0..0x5b9cce7, including unwind.

## Evidence

Change types: non-ui

Test results: [Offline log](validation.txt) includes two ThinLTO builds,
negative controls, cursor, initial-flag and release tests and the locked
crate suite. Repository checks run separately.

Proof of change: [Collector and tests](../../../src/node115-consensus/src/rpc_prefix.rs),
[comparison records](records.json) and [unlinked function](rebuilt.hex).
This entry was unregistered before this batch.

Runtime logs: [Static comparison and Rust tests](validation.txt).
The shared library is never loaded. No node execution or network.

## Reproduce

From repository root, Python 3.12.3, Capstone 5.0.7, rustc 1.95.0 and LLVM 22.1.2.

```bash
P=research/work-items/RE-008-node115-consensus-identity-batch-8
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B "$P/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
make catalogue && make verify test catalogue-check
```

## Target and reconstruction

The incoming call at 0x50f9628 supplies a 32-byte descriptor. For nonempty
input the store at 0x5b9cad9 advances the descriptor by one key, even
on first miss. Subsequent keys advance a local cursor. The Rust collector
takes the first key explicitly, then chains it with a cloned iterator.
A by-reference iterator walked the stored cursor on every lookup in an
early build. The failure byte is set only on a miss. Tests verify that
the existing flag does not prevent lookup. Repeated keys retain repeated
handles. After four handles, the next successful append forces growth.

The [probe](probe.rs) models the two object offsets and the trace
wrapper. A second entry keeps the tracing flag and caller variable.
A byte-vector reserve caller preserves the shared size and alignment
arguments at 0x5963a10. The first allocation uses the observed 32-byte
[allocator boundary](allocator.rs). The probe models a handle by its
atomic count and opaque final release. A concrete Arc with a local
destructor instead gave a direct drop call. Both target cleanup paths
use slot 0x64e4cb8. The tests use safe reference counting to observe
retention and cleanup after an injected lookup panic.

The [verifier](verify.py) places the call using whitespace at
node/src/consensus/rpc.rs:139:51 and checks both inline descriptors
and both references to Location 0x64ab058. It reads the saved Rust
ThinLTO object directly. All 15 four-byte displacements are actual
PC32, PLT32 or GOTPCREL fields. 516/567 raw positions and 507/507
unmasked positions agree. Applying S + A - P at the recorded addresses
predicts all 567 bytes. Eleven instruction mutations fail masked
comparison. Redirecting each field individually fails full prediction.

One relocation-qualified window, zero raw-equal windows. Lookup and trace
internals, the value type, allocation helpers, exception metadata and
public RPC response remain outside the claim. No gate change. The next
unregistered closure FDE by size is 0x595e5c0.

# RE-008 #3928 | Validator unregister compact history on Linux x86-64 #115

Target artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source baseline inspected at 8d937f7e7fdb51b859b17a612e625be1f04f3457.
The parent of the packet commit identifies the final checkout after Boat sync.

## Observations

The prior RE-010-node115-validator-unregister-source packet identifies the
selected removal path and models ordered history. Its lib.rs required the
caller to supply logical rows. The new standalone compact_history.rs reads physical
slots. The integration test and probe pass its key as a single logical row
to the existing removal and follow-up operations, including zero for empty.
This projection only preserves the observed read. The module is available
by path and is outside the public crate exports. An initial lib.rs integration
failed make verify because the prior RE-010 manifest pins its hash. Restoring
the original library preserves that evidence and leaves wiring to a future
caller open.
The no_std crate uses core and alloc with no external Cargo dependencies.
Existing tests/contract.rs checks the logical transition against the list
fixtures in tests/reference.tsv from tests/reference.py.

offline.log records raw disassembly and both .eh_frame extents with body
hashes. In the two decoded ranges the calls to 0x3c36ba0 occur at 0x3c3e77b
(selected, followed by the 0x1a2 store) and 0x3c3ea49 (other context).
At 0x3c36bbe the word at +0x48 feeds NEG. Only 0x8000000000000000
overflows, skipping the JNO to 0x3c36ccb. On the taken edge, a zero
+0x60 word branches to a zero store at 0x3c36e72. Otherwise the code adds
+0x58, decrements, and subtracts +0x48 once if the unsigned index reaches
or exceeds it. LEA and SHL multiply by 5 and 16. The +0x50 pointer supplies
the base for an eight-byte load at row offset zero.

## Interpretation and limits

These operations support a ring with capacity, pointer, head and length.
CompactHistory accepts a separate resolved slot slice and ignores the pointer
word. Rejecting inconsistent dimensions is an adapter invariant. No target
error behavior is inferred for malformed memory. The physical tree branch,
pointer resolution, native map layout, other caller semantics and outer
authorization remain open. No captured code ran. No masks, compiler identity,
registered byte window, whole ELF equivalence or gate change claimed.
Both leads remain unregistered in the inspected catalogue. A next step is
testing rightmost descent with a bounded tree snapshot.

## Evidence

- Change types: non-ui
- Test results: Linux AMD64, Python 3.12.3, Capstone 5.0.7, rustc 1.95.0.
  Six Rust tests include full logical state comparisons for capacities 0
  through 17 and five invalid headers. See tests.log.
- Proof of change: verify.py checks the contiguous compact branch, FDEs,
  call targets and status. It compiles probe.rs against the actual library
  and compares status and key with an independent static calculation using
  decoded scale, shift, width, predicate and constants. All 1,939 agree.
- Runtime logs: offline.log includes the one-bit change at 0x3c36ce9 from
  43 to 47 in memory after digest verification. Decoding CMOVA in place of
  CMOVAE causes 136 mismatches exactly when head + length - 1 equals capacity.
  None denotes an out-of-range model read. The original artifact is untouched.

Replay from the root with the repository tools on the Python import path
as set by verify.py. The verifier uses work/ for temporary Rust outputs.

```sh
mkdir -p work
p=research/work-items/RE-008-node115-part-staking-06-proof
make doctor
make verify
python3 "$p/verify.py" > work/replay06
cmp work/replay06 "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
cd src/node115-validator-unregister
rustfmt +1.95.0 --edition 2021 --check compact_history.rs
cargo +1.95.0 fmt --check
cargo +1.95.0 clippy --offline --locked -j2 --all-targets -- -D warnings
cargo +1.95.0 test --offline --locked -j2
cargo +1.95.0 test --offline --locked -j2 --release
```

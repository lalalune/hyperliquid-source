# RE-012 #3911 transport 15 | Which refund failures change the packed word?

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `8e5c836fd428db0278924fae5cbf56552a7730f4` plus this change.
The dependency-free crate's lib.rs supplies capacity preparation, decrement
and two probes. contract.rs and node115.rs test these operations. The
registry-free net-utils adapter uses this crate and adds two unconditionally
on permit drop. The crate's prior evidence pins lib.rs by digest. The new
examples/refund.rs keeps that evidence replayable and exercises the real
decrement against synthetic refund results. No production wiring changed.

## Observations

The empty seed catalogue offers no address evidence. The verifier checks
two actual .eh_frame records from work/index/node-115-fde.tsv against
their common CIE, decodes both extents and checks selected CFG paths.
offline.txt contains body hashes and the selected raw instruction export.

At 0x4770fec a zero provider result takes 0x4771044. Following the successful
byte lock, 0x477106e calls 0x5ce5310 with RDI and RDX both owner+16 and
ESI=1. Nonzero RBX bypasses relocking. The initial batch count is zero.
A null [RBX+16] at 0x5ce53c6 reaches 0x5ce54a3. The XADD address R14+32
is therefore owner+48, the acquisition CAS field at 0x4770f86.

For a positive remainder, 0x5ce54ba branches to 0x5ce55ab for amounts
at least 2^61 before any addition. Otherwise locked XADD writes twice the
amount plus the old word modulo 2^64. At 0x5ce54d3 the unsigned comparison
uses (old >> 1) + amount against the same exclusive limit. Equality takes
0x5ce55d8 after the write, even if the stored word wrapped. The logical sum
fits u64. No rollback occurs within this slice. Adding an even value
preserves bit zero, including a closure between acquisition and refund.

## Interpretation and limits

Null queue is interpreted as no waiter. The outcome names and SeqCst are
local choices. Zero models the no-add path. The 310 cases compare the Rust
example to static register transfers, including a separate uncontended
decrement on the resulting synthetic state even for error edges. Only one
permit is established at this call site. Large amounts, malformed words
and probes after failure make no claim of caller reachability or recovery.
No target execution, queue processing, panic handling, concurrency proof,
constructor changes or compiler identity claim. Both FDEs already have
catalogue windows (node115-fp-ip-4770f40 and node115-ovf-vendor-5ce5310).
No new registerable bytes or gate change.

## Evidence

Test results: make doctor and make verify passed. Six Rust tests in tests.txt
and six prior checks in legacy.txt passed. Replay from the root with

```sh
p=research/work-items/RE-012-node115-part-transport-15-proof
make doctor
make verify
cargo +1.95.0 test --offline --locked --release -j2 --all-targets --manifest-path src/node115-packed-word-step/Cargo.toml
HYPERLIQUID_PACKED_WORD_RUSTC=$(rustup which --toolchain 1.94.1 rustc) python3 -m unittest discover -s tests -p test_packed_word_step115_rust.py -v
python3 "$p/verify.py" >work/replay15 && diff -u "$p/offline.txt" work/replay15
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: offline.txt records 310 matches and 40 and 8 differences
when independently corrupting the first and second JAE opcode to JA below
the input hash check. Both controls re-decode the changed instruction.
Change types: non-ui

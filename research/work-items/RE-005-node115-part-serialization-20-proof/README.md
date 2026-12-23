# RE-005 #3907 greeting sizing before allocation

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Worker part-serialization-20. Tested on base 166a594cb09de4f23469b7390c0fc3d1cdbfc67e
with the accompanying src/node115-greeting-encoder changes. The final commit
is identified in the submission to avoid a self-reference.

## Observations

The catalogue assigns the crate to serialization. The seed list is empty.
From work/index/node-115-fde.tsv we selected three records and independently
read their .eh_frame PC ranges. static.log records 342 decoded instructions
by count and selected disassembly. The verifier checks direct jump destinations
against instruction boundaries and resolves the six signed table entries
at 0x60be4c for the indirect jump. No reachability claim for all instructions.

* 0x232b876 initializes rsp+40 to zero. 0x232b89d calls 0x2cd6aa0 with
  rdx=rsp+30. On tag 8 the wrapper reads rsp+40 into r13, branches on
  sign and passes a positive count in rdi to the indirect call through
  0x64df480. It saves r13 as capacity and calls 0x2cd6de0 at 0x232b91a.
* Kind1 enters 0x2cd6be6, adds one to the count at rdx+10 and calls
  0x29360e0 for +18, +8, +10 (hex). Kinds 2 through 5 share a single
  increment. Kind0 counts the blob length, checks carry before committing
  the raw span, counts +98 and selects children including 0x232d750
  twice for vectors, 0x2702730 for maps and 0x2a01180 for fixed parts.
* The count helper compares against 251 and 65536 and shifts by 32.
  The paths add 1, 3, 5 or 9. For example 0x293610e stores old+1
  before the unsigned old < 2^64-3 check for a three-byte value.
  A mutated instruction with cutoff 250 fails the same disassembly check.

## Interpretation and limits

The former Rust writer grew a fresh empty vector. The new encoded_len
and encode share a typed traversal. The first pass checks u64 additions
and the signed capacity limit before requesting the output buffer.
The size errors project control boundaries. Only synthetic starting
counters exercise overflow. The wrapper starts at zero.

The existing lib.rs wire schema and tests/schema.tsv derive from
RE-017-node115-greeting-encoder-source. See also RE-017-abci-greeting-115
for wrapper attribution and RE-005-node115-serialization-enum-size-encoders
for prior size codegen. Child lengths use the established successful wire
schema. This packet directly checks the outer calls and compact size helper,
without re-proving each child. The existing node115-varint-buffer-writer
writes integers and node115-nested-certificate-decision supplies SigMap
and signature types. Both passes walk live tree or wrapped ring entries
without allocating an intermediate entries vector. Valid geometry is required.
No dependency changes. No captured execution, allocator or panic ABI,
compiler identity, new byte window candidate or gate claim.

## Evidence

Change types: non-ui

Test results: Rust 1.95.0, seven tests passed including adversarial_115,
3,120 schema comparisons (26 fixtures x 4 modes x 30 heads) and 512 Kind1
width combinations checking length and capacity. See rust.log and static.log.
make doctor passed. Two earlier make verify runs hit Boat command timeouts
(120 and 600 seconds) in verify_packets.py after artifact and import checks.
Full repository verification remains open.

Proof of change: Replay from the repository root with Python 3, Capstone
5.0.7 and pyelftools 0.32. The static verifier uses the original ELF only.
The Rust tests independently exercise the reconstructed crate.

```sh
p=research/work-items/RE-005-node115-part-serialization-20-proof
python3 "$p/verify.py" >work/replay20.log
diff -u "$p/static.log" work/replay20.log
cargo +1.95.0 test --locked --offline -j2 --manifest-path src/node115-greeting-encoder/Cargo.toml --target-dir work/c20
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

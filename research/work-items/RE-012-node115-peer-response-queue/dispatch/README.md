# RE-012 #3927 · Which length gates peer queue append?

Component node-runtime, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 8f3596f6c6a6dc6d6c2146b297b752da02dce5f2. MIT source in
src/node115-peer-queue/lib.rs and tests/dispatch.rs.

## Evidence

Change types: non-ui

Proof of change: Previously append_selected filtered directly into the
queue and exposed only the final count. It now materializes a temporary
vector and shares the source-count branch with append_rows. The latter
connects the reconstructed borrowed iterator to queue append. Its Option
reports the observed path for tests. It makes no native return ABI claim.

Within the caller FDE [0x2cc1120,0x2cc971b), 0x2cc6463 loads the last
set word at rsp+0x7f0. RBX survives the straight-line copies into the
0x44 path. 0x2cc666a saves it at rsp+0xed8 before iterator setup.
On the ring route this is the count used in the split at 0x2cc690e
and 0x2cc6925. On the tree route it supplies the iterator's remaining
length at +0x40 via 0x2cc69e8, cleared for a null root. See the
[tree step](../tree-next-link/README.md) and
[set normalization](../../RE-012-node115-peers-response-set/README.md).
Valid normalized sets and fresh iterators are premises.

0x2cc6a03 collects into rsp+0x16b0. Both fallthrough and normal return
from the optional indirect call at 0x2cc76ba reach 0x2cc6a16. The zero
test uses the saved source count. Zero skips to cleanup at 0x2cc6c2a.
Otherwise 0x2cc6a25 loads pointer and selected length, computes the
exclusive end using scale four, and calls 0x2486360 on r13 even when
start equals end. Cleanup independently tests vector capacity and
uses capacity times four at the sdallocx slot. These three lengths
can differ. The static replay compares both called FDEs to the prior
linked Rust bodies and checks six altered instruction operands/branches.

Test results: Eight tests passed in debug and release, including empty
input versus all false flags, wrapped destination, duplicate keys, tree
growth and the previous frozen decoder corpus. The selected-length
Rust mutant fails the dispatch test with None instead of Some(0).
The existing slice adapter still returns zero in both cases.

Runtime logs: [offline.log](offline.log) gives image VAs, raw bytes,
tool versions, hashes and corruption results. [mutation.log](mutation.log)
is the expected failure of the isolated mutant. No captured code ran.

## Reproduce

Run at the repository root with the existing locked peer queue dependencies,
GNU readelf, Python Capstone 5.0.7 and Rust 1.95.0.

```sh
p=research/work-items/RE-012-node115-peer-response-queue/dispatch
python3 "$p/check.py" | diff - "$p/offline.log"
bash "$p/control.sh" | diff - "$p/mutation.log"
cargo test --locked --offline --manifest-path src/node115-peer-queue/Cargo.toml
cargo test --locked --offline --release --manifest-path src/node115-peer-queue/Cargo.toml
```

## Limits

Selected normal returns only. The source omits intervening diagnostics,
lazy initialization effects, unwind and allocation failure. The check
uses code file offsets VA minus 4096 and covers selected caller spans.
No additional registered bytes or gate requested. Next trace the r13
destination back to its owning state and verify the next consumer.

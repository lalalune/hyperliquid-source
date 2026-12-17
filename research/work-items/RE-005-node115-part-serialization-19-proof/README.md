# RE-005 #3907 — limited GossipRpcRequest slice result on node #115

Linux x86-64, artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base edeceb922d94bc10eb052b6140adf0cb7c84fe3a. Worker part-serialization-19.
The crate previously exposed prefix state only. The earlier
RE-005-node115-gossip-request-wrapper packet scoped out decoder errors and
nonzero selector paths. The generic caller already has a partial compiler
comparison in RE-012-i3911-net-utils-maybe-block-in-place-wave3. Here we
connect the three local paths to the concrete request and implement the
success-only count in src/node115-gossip-rpc-request/limited/lib.rs.

## Observations

See offline.log for ELF VAs, raw instructions and direct calls. The verifier
reads the actual pcrel FDE fields at 0x1304100 and 0xfc6088, disassembles
both complete ranges and checks local direct jump destinations.
At 0x4e4a1e0 the zero selector branches to 0x4e4a284. On the other side
r13/r15/rbp save input pointer, length and limit pointer. The branch
at 0x4e4a232 targets 0x4e4a396 and the fallthrough at 0x4e4a525
leads to the third setup. Conditional on reaching each setup, the calls
at 0x4e4a2bd, 0x4e4a3c5 and 0x4e4a560 pass mode 1, dereferenced limit,
input, length and zero charge. The decoder 0x5aac6a0 calls 0x5821150
and has two calls to 0x5821250. The other three suggested reader FDEs
are outside this direct chain. The catalogue has no address seeds.

All three compare the returned byte with 18. Equality subtracts remaining
length from the saved length and branches out on borrow. On no borrow,
EDX=1, ECX=40, ESI=24. Inequality copies the error tag, reloads the
last result word over the saved length and sets EDX=0, ECX=24, ESI=16.
The merged stores put RAX at output+ESI, the length register at output+ECX
and RDX at output+32. Thus the error path has no count store at +40.
The verifier compares the straight-line copy blocks by relative instruction
offset and assembly with r15 spelled r14, checking actual length registers
separately. No byte identity or new registration claimed.

## Interpretation and limits

decode_from_slice models the local result as Result<(Request, usize), Error>.
The flag selects whether physical consumption is available. Safe remaining
slices exclude borrow. Assume valid disjoint storage and ABI-preserved registers.
No inference about inactive bytes, TLS, scheduler, cleanup, outer framing,
network reachability or native ABI. No gates changed. The target was only read.

Cargo.lock links node115-u64-reader-state directly. Its lib.rs and the
separate reader adapter's imported source both hash to
fd6afd281a93e28074d355f28306c340bb88c2f492ebc3501a879874d65c4cb2.
reader/tests/target_emulation.rs covers one/four words separately. probe.rs
exercises the existing prefix API. The new limited/tests/limited.rs checks the
190 applicable frozen inputs (40 successes, 150 errors) plus a 5+9+9 byte
request with a suffix. Logical charges 4+8+8 allow 23 consumed bytes at 20.
At 22 available bytes the final FD lacks one byte, while limit 19 fails
before that read. Reversing JNE at 0x4e4a56d in memory must fail the
operand check independently of the file hash.

## Evidence

Change types: non-ui

Test results: Linux AMD64 Python 3.12.3, Capstone 5.0.7, pyelftools,
rustc 1.95.0 (59807616e). From repository root run

```sh
p=research/work-items/RE-005-node115-part-serialization-19-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py"
```

Proof of change: the verifier runs python3 tools/gossip_rpc_request.py to
revalidate the earlier static relation and frozen corpus, then cargo +1.95.0
test --offline --locked -j2 --target-dir work/part19 --manifest-path
src/node115-gossip-rpc-request/limited/Cargo.toml --all-targets and the same
command for src/node115-gossip-rpc-request/Cargo.toml. It compares the
built prefix probe against all 12,187 rows. The static reader relation remains
a human interpretation of the target.

Runtime logs: offline.log records the verifier output, including the rejected
branch mutation and six passing tests. No captured execution or emulation.

An initial in-place addition failed make verify because the original packet
pins lib.rs. Restored the exact file and kept the new API in limited/ with
a path dependency on the pinned crate. No existing manifest was changed.

A second checkout exposed a missing build step. Cargo's test harness can
succeed without creating the standalone prefix probe. The verifier now
builds that executable explicitly before comparing the frozen corpus.

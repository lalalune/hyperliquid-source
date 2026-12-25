# RE-012 #3927 · Reverse selection in the bulk path tree

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d3234f7d7819d7d40036faeca0779479bb05edbd with the assigned source and tests in this commit.

## Evidence

Change types: non-ui

Proof of change: The standalone edition 2024 crate has only std dependencies. Its lib.rs previously offered forward visit and borrowed last. Its unit tests and tests/adversarial_115.rs cover construction, duplicate runs and order checks. A compressed maximum requires a predecessor, sometimes in an internal node. The new consuming method returns the original owned String. The separate replica-end-height implementation already filters a standard BTreeSet. This change covers the reconstructed tree itself without altering that consumer.

Runtime logs: offline.txt contains decoded ELF VAs, instruction bytes, xrefs, rejected mutants and probe results. tests.txt records the isolated Cargo run. No target execution.

Test results: Run from the repository root on Linux AMD64 with Rust 1.95.0, Capstone 5.0.7 and pyelftools 0.32.

```sh
p=research/work-items/RE-012-node115-part-node-runtime-04-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" >work/runtime04-replay.txt
cmp "$p/offline.txt" work/runtime04-replay.txt
cargo +1.95.0 fmt --manifest-path src/node115-bulk-path-tree/Cargo.toml -- --check
cargo +1.95.0 test --locked --offline -j2 --manifest-path src/node115-bulk-path-tree/Cargo.toml
```

## Observations

The verifier parses actual .eh_frame records and decodes seven entire FDE intervals to locate selected instructions. Both relocated calls in 0x595b520 lead through distinct adapters and collectors to 0x1539de0. After the directory maximum, the second result supplies the count at rsp+0x48, offset 0x40 from the cursor base. The call at 0x595b726 reaches 0x5152d00. This helper decrements the remaining count and descends via edge[count] at +0x118. On local exhaustion it climbs using the parent pointer and child index at +0x110, repeating for index zero. For nonzero index i it computes i-1 and loads the next subtree at +0x110+8*i, exactly edge[i-1]. The output uses the original node at +8 with stride 24. The next cursor stores the descended node and index separately.

The caller branches on signed negation overflow for the high-bit-only sentinel. Length below four or unequal final dword reaches 0x595b8da. Equality loops to 0x595b720, directly or after cleanup. The RIP-relative dword at 0x459e84 is .lz4. The survivor reaches a leading slash check after draining remaining entries.

## Interpretation and limits

Popping the right child, then its separator, then the preceding child implements this predecessor sequence without native parent pointers. The new tests cover 477 single-winner or exhausted listings across eight sizes, allocation identity, exact suffix boundaries and duplicate survivors. The probe compares 1,900 Rust results with a flat reverse scan using the extracted four bytes, varying the final printable ASCII byte at selected ranks across 12, 144 and 1,728 entries. Two re-decoded corruptions change the predecessor edge and invert the suffix branch. An initial verifier assumed positive RIP displacement text and failed. Replay resolves the signed displacement.

This is a static behavioral comparison for successful sorted UTF-8 listings. The flat oracle is inferred from selected branches. No claim covers complete CFG reachability, cleanup timing, native layout identity, subsequent parsing, filesystem behavior, compiler-output equality or new registered bytes. Baseline make doctor and make verify passed on 2fb4473e1abffd86473887c9de4c109c40f8ffc5 before subsequent Boat updates. An unrelated missing owners.tsv.gz LFS object interrupted a later auto-refresh. Validation here is isolated to this packet and crate.

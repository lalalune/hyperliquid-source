# RE-008 #3926 — selecting the wide execution result on node #115

Linux x86-64 node SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested on base `18f4691b7180dcc962889c0f3e962ed9080127b3` with the accompanying row-selector edits. The parent package reexports two local crates. Compact-five projects bytes from 80-byte inputs. Row-selector previously selected only 32-byte results. The separate execution-order crate compares logical pairs. History selection can derive maximum words but does not identify the winning 64-byte result image. This change adds that index, including the later equal winner, without adding runtime dependencies.

## Observations

See offline.log for raw instructions, xrefs, FDE hashes and the import. The verifier reads the target's PC-relative FDE fields and CIE links at the indexed addresses, decodes all four ranges and checks internal direct jump destinations against instruction starts. The semantic checks cover selected branches and operands. FDE extent alone does not establish ownership.

* At 0x2af7463 the count from rsp+0x180 gates the store. Zero skips it, one goes directly to the load. The base comes from rsp+0x178. The loop passes current and candidate pointer slots to 0x26a7880 at 0x2af74c6. Signed cmovle after testing AL selects the candidate even on equality. The stride is 64. The load at 0x2af74da feeds owner+0x2d8.
* At 0x26a789a unsigned comparison and seta/sbb precede the early return for unequal words. Equal words lead to a call at 0x26a78af with both +8 addresses. Only zero from 0x2e35350 reaches the trailing descriptors at +40.
* The +40 zero paths clear the corresponding vector register. Otherwise +48..64 supplies two words, the latter landing at iterator+64. 0x2387b20 tests this remaining count before traversal and returns zero on exhaustion. Calls at 0x26a7983 and 0x26a798e precede exhaustion checks. The imported memcmp at slot 0x64dfb50 compares 20 bytes. Equality loops. Left-only exhaustion returns negative, simultaneous exhaustion zero and right-only exhaustion positive.

## Inference and boundary

The new no_std function models valid x86-64 images, normal returns and logical sequences in native visitation order. A zero root suppresses even a stale count. The test with a maximal stale count probes the branch in isolation. Resolvers supply ordered keys and map comparison, following the premises of RE-008-node115-execution-order. Synthetic handles are fixture indices. The verifier links that existing crate only for comparison. It compares the winning index against Rust max_by with compare_64 over every triple of 36 logical rows. This checks composition and ordering, with shared assumptions about map order. It does not execute the target. The public result is an optional index. No owner memory is written. Invalid non-null pointers, short backing storage, physical traversal, producer and publication remain outside the model.

No compiler identity comparison or registerable byte window. The caller 0x2af7150 and comparison helper 0x26a7880 remain leads. The catalogue already lists node115-rsc-23316c0 on the other path. No gate changes.

## Evidence

Change types: non-ui

Test results: 23 Rust tests across four packages. Exact commands and results in tests.log. Run from repository root with Python 3.12, Capstone 5.0.7, pyelftools 0.32, GNU objdump 2.42 and rustc 1.95.0.

Proof of change: Two new unit tests cover empty and singleton slices, unsigned extremes, short circuits, descriptor boundaries, prefix and last-equal selection. The differential checks 46,656 triples. Six single-byte corruptions after authentication are re-decoded and rejected at their changed instructions.

Runtime logs: offline.log and tests.log. Replay with

```sh
p=research/work-items/RE-008-node115-part-consensus-13-proof
python3 "$p/verify.py" > work/13-replay.log
diff -u "$p/offline.log" work/13-replay.log
for d in src/node115-execution-projection src/node115-execution-projection/row-selector src/node115-execution-projection/compact-five src/node115-execution-order; do
  cargo +1.95.0 test --offline --locked -j2 --manifest-path "$d/Cargo.toml"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

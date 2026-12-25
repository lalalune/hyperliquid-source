# RE-005 #3907: both gossip-response decoders of #115 run whole

- Component ID: `serialization` (issue #3907, audit #3929). No gate changes and no new byte windows.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses with
  half-open ranges. The binary is read as data and never executed.
- Reference commit: origin/main `d40ce4420b`.
- Claim status: the rows are observations, produced by interpreting target instructions with
  `tools/x86_115.py` on wire bytes. Type and field names are descriptive only.
- Scope: the issue's behaviour criteria (every variant, scalar boundaries, malformed prefixes, budget and allocation
  failure) for the two decoders `0x2e466b0..0x2e469a9` and `0x5aac7c0..0x5aacc22` with all codec functions below them.

`verification.json` lists the 25 codec functions with extents, roles and executed instructions. 15 of them had not run
in any earlier packet that passes (`RE-005-i3907-codec-execution-census`).

## Rows

`vectors.tsv` has 4,157 inputs. Each fixes the result or error, the bytes used, the stored budget, the bytes that the
target's encoder `0x5822f70` gives for the decoded value, and every allocator call in order. Four sample inputs are cut
at each byte, have each byte replaced by `fe`, run under each limit, and run with each allocation refused.

Findings:

- The two decoders give the same row for all 4,157 inputs, allocator calls included.
- A returned error leaves nothing allocated.
- A repeated signer keeps the last vote. Peers are kept in key order, as a ring up to 64 and as a B-tree above.

## Rust comparison

`src/bincode-fork/tests/gossip_response_decode_emulation_115.rs` compares `GossipResponse` on the 4,133 rows that
return. All agree and no source change was needed. The allocator calls are not compared: `GossipResponse` keeps votes
in vectors. The 24 rows with a refused allocation do not return in the target.

## Controls

- Each of the 250 conditional branches that ran in the 25 functions was inverted. All 250 change a row.
- `rust_mutants.py`: 9 wrong Rust models fail the test.

## Reproduce

```sh
python3 -B research/work-items/RE-005-i3907-gossip-response-decode-emulation/verify.py
python3 -B research/work-items/RE-005-i3907-gossip-response-decode-emulation/rust_mutants.py
(cd src/bincode-fork && cargo test --offline --locked --test gossip_response_decode_emulation_115)
```

`offline.log` holds the outputs and tool versions.

## Unknowns and limits

- The allocator, memcpy, memcmp, the allocation-error handlers and the panic entries are models.
- 3,320 of the 3,644 instructions ran. `verification.json` lists the others: unwinding, and paths for an error that the
  callee does not return.
- The callers that add the clock and the tokio context (`0x26ff210`, `0x58606f0`) ran later, in
  `RE-005-i3907-limited-decode-emulation`.

# RE-010 #3924 · Governance proposal creator 0x3c348b0, interpreted on boundary vectors

- Component ID: action-dispatch (issue #3924, arm 49 gov_propose: the creator behind slot 0x64e5bd0 that the entry
  handler of [RE-010-node115-gov-propose-entry](../RE-010-node115-gov-propose-entry/README.md) calls).
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference commit: origin/main `cc5c7fb130`. Static ELF reads and the offline interpreter `tools/x86_115.py` only;
  the node was not executed.
- Claim status: offsets, constants, branch order, call contracts, rodata and the 55-row table are observations from
  the bytes (interpreted). Names (title, description, category, quorum, stake) are inferences shared with
  [RE-008-node115-staking-identity-batch-16](../RE-008-node115-staking-identity-batch-16/README.md) and
  [RE-010-node115-governance-handlers](../RE-010-node115-governance-handlers/README.md).
- Scope included: the body 0x3c348b0..0x3c34fca (1,818 B) and the outcome of each check, the stored record and the
  freed strings. Real #115 code also runs for the three time callees and the deque search (below). Excluded: the
  internals of the stake sum 0x4221a90, the per-user counter 0x37bfea0 and the map insert 0x3cd9ee0 (stubbed by
  their contracts), and byte identity. Batch 16 already registers the window and its byte match; this packet
  claims no window.
- Prior work: batch 16 matched the bytes outside relocations and listed the quorum table; it did not run the body.
  It also noted that `src/action-dispatch` accepted only categories 0 and 1. That gap is resolved here.

## Reproduce

```bash
p=research/work-items/RE-010-node115-gov-propose-creator
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"                    # re-derives cases.tsv from #115 and runs the 8 controls (~20 s)
(cd src/action-dispatch && CARGO_TARGET_DIR=../../work/target-ad \
  cargo test --offline --test gov_propose_creator_115)
```

Python 3.12.3 (standard library), rustc/cargo 1.95.0. [offline.log](offline.log) has the output.

## Evidence

The FDE is exact: 0x3c348b0..0x3c34fca, 386 instructions. Arguments: rdi is the reply (u16 tag), rsi is the staking
state (+0xd88 of the exchange state, per the entry packet), rdx is the 0x80-byte proposal built by 0x2484830.
Direct calls: 0x455ba20, 0x37bfea0, 0x3cd9ee0, 0x3d0ea20 and `_Unwind_Resume`. Each slot is R_X86_64_RELATIVE:
0x64e7980→0x4221a90, 0x64e0f70→0x15ed960, 0x64e0f78→0x162a9a0, 0x64e0aa0→0x16290d0, panic
0x64df848→0x1681e40, deallocator 0x64df4a0→0x635de30. memcmp 0x64dfb50 is an import. `verify.py` checks 26
witness instructions.

Order observed:

1. 0x3c3491e: title length outside 1..50 gives 0x10f. 0x3c3493f: description length outside 1..1,000 gives 0x110.
   No call happens before these checks.
2. 0x3c3498b: slot 0x64e7980 gets (staking +0xf0, &proposer at proposal +0x64). A result below 1,000,000,000 gives
   0x111.
3. 0x3c349ae: the identifier map at staking +0x130 has two representations.
   - Tag `i64::MIN` means a B-tree: root +0x138, height +0x140, length +0x148. Nodes keep 32-byte keys at +0x580,
     the count at +0x6ea and edges at +0x6f0, and the search compares keys with memcmp.
   - Any other tag is a VecDeque: capacity +0x130, pointer +0x138, head +0x140, length +0x148, 160-byte slots.
     0x455ba20 is a binary search that returns 0 when it finds the key; it runs as real code here.
   A hit gives 0x112, before the count.
4. 0x3c34c14: 0x37bfea0 gets an iterator over the map (tag 0/1 for a B-tree without or with a root, 2 for the
   deque's two slices), 0, and &proposer. A count above the map length panics at
   `library/core/src/iter/adapters/filter.rs:243:17` (an inlined `filter(..).count()` bound; unreachable). A count
   above 2 gives 0x113.
5. 0x3c34c73: the period depends on the mode byte (+0x78) and the category (+0x79).
   - Modes 1 and 2 read `0x455bc0[category == 0]`: 120 s for category 0 and 300 s for the others.
   - Modes 0 and 3 give 86,400 s for category 0 (0x459ac0) and 518,400 s for the others (0x459418).
   The chrono callees convert the f64 to a duration (0x15ed960), add it to the time of day (0x162a9a0) and add the
   day carry to the packed date (0x16290d0). A failure stores the fallback at 0x4679d0, which is 262142-12-31 (CE
   day 95,745,399), 86,399 s and 999,999,999 ns.
6. 0x3c34df5: the quorum multiplies the base (proposal +0x50, an exact u64→f64) by `0x457660[category]` =
   0.05, 0.1, 0.05, 0.1, with no bounds check. The result is truncated with saturation (bounds 0x459090, 0x459360,
   0x458d58). A product equal to +inf (0x459010) gives 0, but no u64 base reaches it with these shares.
7. 0x3c34f43: 0x3cd9ee0 inserts at (staking +0x130, key = proposal +0x30). The record holds:
   - title +0 and description +0x18, moved (same pointers, capacities kept);
   - an empty vote map +0x30 (0/8/0/0), the quorum +0x50 and the end time +0x58;
   - the proposer +0x64 and the category +0x78.
   The reply is 0x1a2. Every error path frees the description and then the title with `sdallocx(ptr, cap, 0)`.

[cases.tsv](cases.tsv) lists 55 scenarios: title 0/1/50/51/100, description 0/1/1000/1001, check-order pairs, stake
999,999,999/1e9/u64::MAX, B-tree hit and miss (leaf and two-level), deque hit and miss, empty map, count 2/3, count
above the length, all 16 mode × category pairs, quorum bases 0/19/20/2^53+1/u64::MAX, and five end-time edges around
midnight and the last representable day. There are 8 corruption controls, and each must change the table:

| Control | Rows changed |
| --- | --- |
| Title window 2..51 | 3 |
| Description window 2..1,001 | 2 |
| Stake minimum +1 | 45 |
| Hit tag 0x111 | 3 |
| Active limit 3 | 2 |
| Mode 3 takes the test periods | 6 |
| Category read from the mode byte | 34 |
| Quorum table +8 | 38 |

## Implementation and comparison

Divergence found and fixed. `src/action-dispatch/src/governance.rs` accepted only categories 0 and 1. It returned
`InvalidProposalWindow` for 2 and 3, which the wire decoder produces (`accelerated, constitutional, ecosystem,
electoral`; action-wire `ProposalCategory`), and it computed the quorum from the window, so a category 2 proposal
would get 10%. The node accepts all four categories (rows `mode*_cat2`, `mode*_cat3`). The model now stores
`node115_staking::ProposalKind` and uses its `long_window` (category ≠ 0) and `quorum` (0x457660). The field
`Proposal::long_window` became `kind`. A byte above 3 is still a model-only error: the node would read past the
table, and the wire cannot produce one. In `tests/handler_admission.rs`, the assertion
`InvalidProposalWindow(2)` was wrong for #115. It now uses byte 4. The stored-kind assertion moved from
`long_window` to `Kind1`.

`src/action-dispatch/tests/gov_propose_creator_115.rs` (MIT) reads cases.tsv. It has two tests.

- `staking_creator_gate_agrees_with_interpreted_creator` runs `node115_staking::validate_proposal_creation` and
  `ProposalKind::quorum` on 54 rows (all except the panic row). It needs the node's tag, the end time after the
  0x4679d0 clamp, and the quorum.
- `gov_propose_arm_agrees_with_interpreted_creator` runs dispatcher arm 49 on the 47 rows the entry handler lets
  through. Those are modes 0..2, titles up to 100 bytes and descriptions up to 1,000 bytes. For the 0x1a2 rows it
  checks the stored record: lengths, proposer, empty votes, quorum, end time and category.

Both tests pass. Model controls, each applied alone and then reverted, each fail the dispatcher test:

| Control | Result |
| --- | --- |
| Reject category 2 (the old domain) | `InvalidProposalWindow(2)` instead of created |
| Quorum keyed on the window | 1000 instead of 500 |
| Drop the fallback clamp | day 95,745,405 instead of the 0x4679d0 instant |

## Results and limitations

The table has 55 scenarios. Of these, 8 of 8 binary controls and 3 of 3 model controls are detected. One model
divergence was fixed. There is no gate change and no new byte-window credit.

Open items:

- `node115_staking::GovernanceState::propose` stores the unclamped end. Its own window passes only because the
  dispatcher clamps. That crate belongs to the staking lane (#3928) and was not changed.
- The counter 0x37bfea0 and the stake sum 0x4221a90 are stubbed by contract. Batch 16 says the counter compares
  proposal +0x64 with the user; this packet does not interpret it.
- It is unknown which code paths put the identifier map into its VecDeque representation.

# RE-017 · Voted-stake sum behind has_bridge_quorum (0x4351520) rebuilt from source

Staking on Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One complete FDE, 418 B, compiled from source: 403 B raw-equal and 0 bytes
differ outside the 4 relocation fields. Found from the assets part list
(issue #3908 lane); the code belongs to staking, like its only caller.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 (59807616e 2026-04-14)
and Python 3 with capstone:

```sh
(cd research/work-items/RE-017-node115-voted-stake-sum && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-017-node115-voted-stake-sum/census.py --verify --rebuild
python3 research/work-items/RE-017-node115-voted-stake-sum/controls.py
python3 tools/run_tests.py --only tests/test_staking_voted_stake_sum_115.py
```

[offline.log](offline.log) holds the commands and their output.

## Observations (from the binary)

- 0x4351520..0x43516c2 is one `.eh_frame` FDE. Its only direct caller is
  0x422e100, inside 0x422e0f0 (`has_bridge_quorum`, registered from the
  [RE-011 batch 24](../RE-011-node115-bridge-identity-batch-24/README.md) probe as component staking).
- It reads a map pointer from `[rdi+0x48]`, then calls 0x37c9490 (BTreeSet
  iterator `next`, registered as an alloc window) until it returns null.
- For each 32-byte key it tests the map discriminant with `neg/jno` on the
  first word (niche `i64::MIN`). Small form: calls 0x455abb0
  (`VecDeque::binary_search_by`, registered as an alloc window), checks the index
  against the length, wraps it by the capacity it loaded before the call and reads the
  `u64` after the 32-byte key in a 40-byte row. Large form: walks BTreeMap nodes,
  comparing keys with `memcmp` through GOT slot 0x64dfb50, values at node+0x160.
- Found stakes are summed with `add`/`jb`; a carry returns `None` (eax 0).
  Exhaustion returns `Some(sum)` (eax 1, rdx sum).

## Source and build

[harness/probe.rs](harness/probe.rs) is the RE-011 batch-24 probe with one change:
`voted_stake_helper` is written as an iterator chain,
`from_fn(next).filter_map(|key| stake_of(stakes, key)).try_fold(0, checked_add)`,
with the lookup in an inline `stake_of` helper. The batch-24 shape (lookup
written inline in a `while let` loop with `?`) gives other bodies (controls below).
The crate is built with `codegen-units = 1`, thin LTO, overflow checks (see
[census.py](census.py) `PROFILE`).

Build devices, not claims about the node: `voted_stake_helper`, `bset_next` and
`bsearch_stake` are `inline(never)`. In #115 the helper calls the BTreeSet iterator
`next` and `VecDeque::binary_search_by` directly; here they are reached through the
never-inlined wrappers `bset_next` and `bsearch_stake`. Our `bsearch_stake` has the
size of 0x455abb0 (492 B); that extent is already registered and gets no credit here.
`bset_next` is 522 B against 545 B at 0x37c9490. Neither wrapper was compared further.

## Comparison

[census.py](census.py) `--verify` checks the committed body against #115 with
relocations masked; `--rebuild` rebuilds offline and requires the same body.
Relocations: two PLT32 calls to `bset_next` (target 0x37c9490), one GOTPCREL to
`memcmp` (target slot 0x64dfb50) and one PLT32 call to `bsearch_stake` (target 0x455abb0).

[controls.py](controls.py) rebuilds four variants (output in offline.log):

| build | size | differing normalized instructions |
| --- | --- | --- |
| this harness, codegen-units 1 (registered) | 418 B | 0 |
| this harness, codegen-units 16 | 458 B | 51 |
| batch-24 loop shape, codegen-units 1 | 423 B | 39 |
| batch-24 loop shape, codegen-units 16 | 429 B | 63 |

## Inference

The capacity reuse across the binary-search call means the compiler knew that call
does not write memory. In our builds that happens only when the
`binary_search_by` instance is in the same codegen unit as the helper (one unit here).
In #115 the node crate is large, and unit merging presumably put them together. That has not
been simulated (`cgusim.py` not run).

## Unknowns

- The real crate, module and function names; the node may use a different
  iterator adapter with the same code.
- Why `bset_next` differs in size from 0x37c9490.
- The node codegen-unit layout. The registered build uses one unit as a device.

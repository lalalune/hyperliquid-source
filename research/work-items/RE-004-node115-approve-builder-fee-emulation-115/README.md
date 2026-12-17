# RE-004 · approve_builder_fee emulation 0x3c1a510 · #3913

Target Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The node is never executed; `tools/x86_115.py` interprets the pinned ELF bytes offline.

## Claim (behavior evidence, no gate change by itself)

The approval writer [0x3c1a510..0x3c1ae41](../RE-004-node115-approve-builder-fee/README.md) was compared by
bytes, and its logic read statically in [RE-010-node115-builder-approval-source](../RE-010-node115-builder-approval-source/README.md).
It is now also **run** from entry to return on 125 state-machine cases:

- vacant user (zero and nonzero fee); every deque size 0..10 with a new key sorting first, in the middle
  and last; replacement of the first, middle and last fee at counts 1, 2, 5 and 10; refusal with `0x13c`
  at counts 11, 12, 20 and 31 for a new key and for replacing the first or last fee; zero fee removing the
  first, middle and last key at counts 1, 2, 3, 5, 10, 11, 20 and 31 and a zero fee for an absent key (the
  count gate is bypassed); empty row; keys that differ from a neighbour only in the first or only in the
  last byte; six wrapped ring layouts (head and spare capacity varied) for replacement, removal and insertion;
  tree-form maps (40 approvals): refusal and zero-fee removal through the tree.
- Raw fee words: `0x8000000000000000` (-0.0) and `0x7ff8000000000000` (NaN) are **nonzero** to the target
  (the test is on the raw word at 0x3c1a5f4), so they insert, replace and are refused above ten like any
  other fee; fee `1` and `u64::MAX` are stored unchanged at element +0x18.
- Result: status `0x1a2` 108 times and `0x13c` 17 times; on every case the final approvals, the user row
  (created before any branch, also for a zero fee) and the order of the hook calls (`hash`, `find`, `entry`,
  then `insert@index` / `tree-remove` / none) equal the independent expectation in `verify.py`.
- 15 one-byte code mutations (user-found test, zero-fee test, count word, refusal status, limit ten, count
  gate, the two tree-form tests, success status, the two builder-found tests, ring head index, ring wrap,
  element size, fee offset) each change some interpreted output.
- `src/node115-builder-approval/tests/emulation.rs` replays `cases.tsv` against
  `node115_builder_approval::approve`: all 125 rows agree on status, approvals and user creation.

## Observations

- The deque search 0x4553fd0 (binary search by 20-byte memcmp over a ring of 0x20-byte elements) and the ring
  slide 0x456fb70 run as target code; removal of the first, middle and last key and of wrapped rows leaves the
  ring equal to the model's sorted sequence.
- Replacement writes only the u64 at element +0x18; neighbouring keys and fees are untouched.

## Limits

- The user map hooks (0x4717440 hash, 0x3ee6280 lookup, 0x4717c50 entry) check their arguments but the user map
  itself is not interpreted; the vacant row is built by the harness (empty deque: capacity 0, dangling buffer 8,
  head 0, length 0), taken from the writer's own use of it.
- The deque insertion 0x4549b40 and the tree removal 0x3901f10 are hooks that check the map, index and item
  words; their internals are not interpreted. Conversions between deque and tree form (length 0x40 up,
  below 0x20 down, calls 0x3880f30 / 0x3db2cf0) are not exercised: they need counts at or above 32 with a
  removal across the threshold. 181 of 457 instructions of the writer are interpreted.
- Fixture names and layouts are inferred. No identity claim; no component gate changes.

## Reproduce

```
python3 research/work-items/RE-004-node115-approve-builder-fee-emulation-115/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-builder-approval/Cargo.toml --test emulation
```

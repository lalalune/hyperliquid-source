# RE-010 outcome deployer eligibility in the exchange stake check

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

This closes the outcome predicate contract in the
[earlier stake comparison](../RE-010-node115-exchange-transitions/stake.py).
The implementation is in `src/exchange/src/outcome.rs` and
`src/exchange/src/stake_requirement.rs`. Tests are in
`src/exchange/tests/outcome_deployer.rs`. The stake comparison now supplies
the registry on both sides, retaining its previous 1,600 inputs and outputs.

## Evidence

- Change types: non-ui
- Test results: [6,611 registry inputs](differential.json), each run through
  the direct predicate and stake arm 3. Both the returned payload and the
  unit count agree. The full transition replay still agrees on 46,308 cases.
- Proof of change: [object comparison](bindings.json), [rebuilt search](rebuilt.hex)
  and [offline replay](verify.py). The selector now reads the actual active
  byte. The Rust constructor replaces either initial eligibility value.
- Runtime logs: [validation.txt](validation.txt). No captured program was run.

## Observations

At 0x2c58dcd the fourth stake arm passes the exchange pointer +0xd8,
the 20-byte address and a return buffer to 0x420e470. The validator reads
the map at +0x140, hence exchange +0x218 in this caller. A first word of
`1 << 63` selects tree traversal. Keys begin at node +0x378, the count is
at +0x456, children begin at +0x458 and values have stride 0x50. The other
path calls 0x4554ae0 on a sorted circular deque of stride 0x68, key at
+0 and value at +0x18. Both reach the byte test at 0x420e615.

| Lookup | Live result | Stake units | Cases |
| --- | --- | ---: | ---: |
| Absent | 0x191, 23 bytes at 0x7c8a97 | 0 | 1,757 |
| Present, +0x4c zero | 0x191, 30 bytes at 0x7c8aae | 0 | 1,618 |
| Present, +0x4c nonzero | 0x1a2, input address at +2 | 1 | 3,236 |

The replay decodes the predicate, deque search, caller and reached
cleanup paths at 0x42320d0 and 0x3d08df0. It models the imported memcmp
at 0x64dfb50 with lexicographic ordering after checking the dynamic symbol
and length. Cases cover every head for lengths zero through 15 and trees
through two internal levels, including separators, empty maps, edge gaps,
final-byte differences and active bytes 0, 1 and 255. The last value
probes a noncanonical byte. No meaning for the other 79 bytes is inferred.
The typed Rust result excludes uninitialized padding and destructor state.
Three target mutations change the value offset, flag offset or branch.

## Compiled comparison and limits

The exchange release archive identifies the specific
`VecDeque::binary_search_by` instantiation from the validator relocation.
All 435 bytes outside five four-byte GOTPCREL operands agree. Each source
operand names memcmp with addend -4, and each target call resolves to the
verified imported slot. Twelve mutations were rejected. The complete
455-byte FDE is registered as a rust-alloc dependency under foundation,
consistent with the [existing map census](../RE-001-node115-foundation-map-search/).
It adds no exchange or first-party credit. The validator is 350 bytes
against 749 in #115. The negative comparison retains the two full streams.
The original Rust error type and the full validator identity remain open.

Run `python3 -B research/work-items/RE-010-node115-exchange-deployer/verify.py`
and `python3 -B research/work-items/RE-010-node115-exchange-transitions/verify.py`
from the root using the offline Cargo cache and rustc 1.95.0. The comparison
writes raw input and both answer streams to `work/exchange115/deployer-*`.
Check this packet with `sha256sum -c MANIFEST.sha256` in its directory.

# RE-001 #3929 · Staking Proposal writer

Staking, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 3fa7fb07e4. Can the complete Proposal writer left open by the
[staking record comparison](../RE-008-node115-staking-record-writers/README.md)
be reproduced with a shared L1Map and an outlined Time conversion?

## Evidence

ELF VAs, code offsets VA − 0x1000. The ABCI field writer at 0x3d30d90
loads `c_staking` at 0x3d30db7. Call 0x3d31094 enters 0x3d30a90, which
loads `proposals` at 0x3d30aae. It calls 0x417d5a0 at 0x3d30ba9. Its
call at 0x417d8a4 reaches the complete 0x3c32760–0x3c32a75 FDE. The
nested value is allocated to staking. See the [outer map field evidence](../RE-009-node115-abci-rmp-l1map-staking-wide-row-serialize-fields/README.md).

The writer selects map or array length seven. It writes title and
description from string parts +8/+16 and +32/+40, passes +88 with
`Time` for end, and selects two representations at +48 for votes.
The deque arm calls 0x4561f00. The resulting iterator feeds 0x412d830.
The proposer at +100 calls 0x4200500, then +80 and +120 go to field
writers 0x3d323f0 and 0x3d32490. Both keys are checked separately.
The latter's table at 0x7b96e4 leads in index order to accelerated,
constitutional, ecosystem and electoral. The alternate order from the
RE-002 type library left the outer extent unchanged but matched only
121/211 raw bytes of that helper and failed outside its relocations.

## Implementation and comparison

[proposal.rs](proposal.rs) adapts the MIT RE-002 trading-state-encoders
Proposal and Vote models with the RE-008 category order. The borrowed
RE-004 hex routine writes 20-byte addresses. The L1Map source comes from
RE-002. [build.sh](build.sh) enables its inline-maps feature and gives
iter an inline(always) hint in the build directory only. The probe with
the feature alone gave 666 bytes with a separate iterator constructor.
The hints and the shared dynamic-name Time root are compilation choices.
They do not identify original attributes, type names or build flags.

Two builds agree. The [789-byte symbol](bodies.bin) has 720 raw equal
bytes and 705/705 equal outside RELA. Only 15 PLT32 calls and six PC32
data operands are masked, all four bytes with addend −4. One qualified
window, zero raw-equal bodies. [comparison.json](comparison.json) stores
all destinations, callers, literal and category checks, raw differences,
helper comparisons and unwind. FDE bytes from +12 agree, no LSDA.
Replay tolerates symbol suffix and CIE distance changes. Truncation, a
one-byte start shift and individual low-bit changes at all 789 offsets
must fail.

The 108-byte deque iterator matches raw. Length, string, user, quorum
and category helpers agree outside RELA. Time is 189 vs 172 bytes,
vote collection 1892 vs 1451. No helper credit. Downstream destinations,
data, vtables, full unwind, source provenance of inferred types and
whole-ELF identity remain open. Next compare the inlining of map entry
serialization in the vote collector. No execution or gate change.

## Replay

From repository root, Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, Rust/Cargo 1.95.0 (59807616e, LLVM 22.1.2).
Offline RE-006 orderbook-twap-writers lock, opt-level 3, checked
overflow, ThinLTO, 16 codegen units.

```sh
p=research/work-items/RE-001-node115-residual-staking-proposal
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/i15k work/i15l; do
    bash "$p/build.sh" "$d"
    python3 "$p/check.py" "$d"
done
# Registration after review
python3 "$p/check.py" work/i15k --register
make catalogue
make verify catalogue-check
```

# RE-004 #3913 · Distribution into the indexed fee ledger

Fees, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 5db0e5d1a6. The [indexed ledger](../../../src/node115-fees/indexed-credit/)
implemented the individual credits. [distribution.rs](distribution.rs) adds
the scaled record consumer to that implementation in an offline comparison
build. The ledger's original source and pinned comparison remain unchanged.

## Evidence

Change types: non-ui

Proof of change: [Complete target bytes, FDE, xrefs, object fields and credit comparisons](census.json),
[compiled distribution body](bodies.bin) and [two-build log](offline.log).

Runtime logs: [Static instruction interpretation versus compiled Rust](replay.log).
Only the independently built Rust fixture executes natively.

Test results: 18,347 cases agree on the observed ledger projection and
11,863 ordered add/subtract reports. The changed cutoff is detected.
Distribution is **unmatched**, 1,264 compiled bytes versus 1,320 target bytes.
No aligned comparison, masks, prefix credit or gate change for this body.

### Observations

The .eh_frame FDE at ELF VA 0xe513fc spans [0x3c1ae50,0x3c1b378).
E8 sites 0x3c10bc9 and 0x4489d83 in callers 0x3c10000 and 0x44896f0
resolve to the start. The target subtracts 0xa8 from RSP at +10, the object
0x88. The first lookup calls hash 0x4717440, probe 0x3ee6280, insert
0x4717c50, token entry 0x3cd7aa0 and ensure 0x3f14bc0. The second uses
0x4718060 for insert. Six diagnostic calls use slot 0x64e4ea8.
The row and remainder credits at 0x3c1b29b and 0x3c1b315 call 0x3c1a250
directly. Both object references use GOTPCREL. The target tests the iterator
at 0x3c1b1d0 and checks the fraction twice, at 0x3c1b20d and 0x3c1b26a.

The [instruction study](../fees-credit-distribution-115/README.md) establishes
the 120-byte record and six-word cell offsets. In this build protocol credit
precedes both subtractions. Each borrow reports separately. Rows use the
original total for multiplication and the remaining balance for admission.
A numerator of 101001 on total 7 distinguishes rejection from accepting a
row whose truncated product still fits. The negative control changes the
interpreter's double at 0x4590b8 from 1.01 to 1.02 in memory only.

### Implementation and comparison

[replay.py](replay.py) obtains expected values directly from the repository's
static #115 decoder and interpreter. It uses all 10,167 original scenarios
with sentinel values and explicit overrides, plus 8,180 distribution cases
with zero initial values and empty Rust maps. [fixtures.rs](fixtures.rs)
checks field sizes and offsets, constructs the Rust records and reports
map sizes, presence, five active words per user and token, and the secondary
total for each of ten possible addresses. Cases include aliases, missing
lists, zero payouts, rows over budget, cutoff neighbors, totals above 2^53,
u64::MAX and independent saturation. Distribution accounts for 16,376 cases,
secondary credit for 995 and extra credit for 976.

The adjacent methods still reproduce the complete object extracts from
[the indexed credit packet](../RE-004-node115-indexed-fee-credit/).
For secondary and extra respectively, 368/411 and 260/283 raw bytes agree.
Binding the prior 13 and 7 four-byte RELA fields (PC32, PLT32 or GOTPCREL,
addend -4) reproduces both bodies. The comparator rejects a changed bit at
each byte after placement. Both already have registrations. No duplicate
credit. The distribution entry has only an extent-mismatch record.

### Inferences and remaining gaps

Names and the Rust option types model the observed offsets. The interpreter
stubs hash, lookup and entry operations. Its known-address flag can differ
from physical Rust occupancy in preloaded cases. The comparison covers
final active words and diagnostic kinds in order. It does not compare the
reserved word, lookup order, diagnostic source strings or machine-level
helper arguments. The add report combines two source Locations. Original
map initialization, helper and panic implementations, unwind rows, indirect
references, global data placement and full component ownership remain open.
No vtable dispatch identified in the distribution body. Next isolate the
split loop's early exit and the two direct credit calls under ThinLTO.

## Reproduce

From repository root on x86-64 Linux, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33 and Rust 1.95.0. Start with a fresh work/fees-distribution.
[build.sh](build.sh) builds the locked indexed-credit dependencies offline
and adds the module to two temporary copies of the ledger using rustc -O,
overflow checks, one CGU and source directory remapping. The objects must
be identical. The capture is read as data only.

```sh
p=research/work-items/RE-004-fees-indexed-distribution
bash "$p/build.sh"
python3 "$p/census.py" >work/distribution.log
diff -u "$p/offline.log" work/distribution.log
python3 "$p/replay.py" >work/distribution-cases.log
diff -u "$p/replay.log" work/distribution-cases.log
python3 -m pytest -q tests/test_fees_credit_distribution_115.py tests/test_fees_credit_caller_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use census.py --write to regenerate the raw extracts.

### Catalogue blocker during verification

At 32eda42c3e, make catalogue rejected the pinned digest for
RE-007-i3916-risk-tier-by-leverage/records.json. The previous digest still
identified records-before-integration.json. The sole JSON difference was
the symbol hash. The existing registration command checks overlaps and
adds this packet's pins, leaving earlier pins untouched. Before refreshing
that single shared evidence digest, the following checks passed.

```sh
d=research/work-items/RE-007-i3916-risk-tier-by-leverage
sha256sum -c "$d/MANIFEST.sha256"
CARGO_BUILD_JOBS=4 python3 "$d/verify.py"
sha256sum "$d/records.json" "$d/records-before-integration.json"
```

The risk shard, original evidence and counted ranges remain unchanged.

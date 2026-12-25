# RE-012 · #3921 · Which address copy feeds each position helper?

**Partial identity result for info-api.** The new Rust filter reproduces the
capture selection and both independent 20-byte loads together. The normalized
instruction diff fell from 188 to 175 lines. Its complete function still falls
30 bytes short. [candidate.json](candidate.json) proposes one unmatched extent
only. Zero aligned bytes, no new matching windows and no gate change.

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Original base `3483a634ba9cdf32ecf21f2831f5073bf8270604`.
Independent MIT Rust adapted from the
[previous filter harness](../RE-015-node115-info-api-position-filter-closure/),
introduced by `f5944e72ce1`. All VAs below are unrebased with exclusive ends.

## Evidence

- Change types: non-ui
- Test results: [offline.log](offline.log) records the serial offline builds,
  compiler versions, comparisons, native fixture results and controls. The
  coordinator owns repository-wide checks.
- Proof of change: [records.json](records.json) retains the FDEs, call sites,
  complete target code, all three complete compiler bodies before and after
  reference placement, normalized diffs, operand records, raw traces and faults.
  [closure.bin](closure.bin) is the unlinked STT_FUNC from the new object.
- Runtime logs: [offline.log](offline.log) covers static interpretation and
  the independently compiled [fixture](fixtures.rs). No captured program ran.

## Reproduce

From the repository root, with the pinned capture, cached locked dependencies,
rustc 1.95.0, GNU binutils, diffutils, Python, Capstone and pyelftools installed,
run the following. The log comparison assumes the recorded tool versions.

```sh
set -eu
p=research/work-items/RE-012-node115-i3921-step2-a
w=work/i3921-step2-a
mkdir -p "$w"
(cd "$p" && sha256sum -c MANIFEST.sha256)
{
  sha256sum artifacts/node/115/hl-node
  rustfmt +1.95.0 --edition 2021 --check "$p/filtered.rs" "$p/fixtures.rs"
  python3 -B -u "$p/build.py"
  python3 -B -u "$p/verify.py"
} > "$w/replay.log"
cmp "$p/offline.log" "$w/replay.log"
```

[build.py](build.py) checks the prior harness manifest and copies its eight
inputs to separate scratch directories. The new build replaces only the
filter section of the copied mylib with [filtered.rs](filtered.rs). The
original Cargo.lock and release profile supply ThinLTO, 16 codegen units,
opt-level 3 and overflow checks. Each build uses one Cargo job. The sys crate
accepts JEMALLOC_OVERRIDE (default /usr/lib/libjemalloc.so) as link metadata.
The object builds use the real tikv-jemallocator crate and stop at saved
post-ThinLTO objects by using true as a no-op linker. No mybin executable
or allocator linkage is claimed. The native test builds mylib separately
with the default allocator. Inputs and generated library hashes are in
records.json. Normal verification reads the packet and writes only scratch.
Replay has no dependency on the live registry or current commit.

## Observations

FDE `0x118e550` covers `0x2c7fd80..0x2c80666`. The 1,262-byte
collector at `0x2370ff0` calls it at `0x2371089` and `0x23712df`.
The zero test on Position +16 precedes dereferencing the captures. Both
flat fixtures pass a null capture argument to the interpreter and only the
qword 2 is written. For a nonzero size the four-pointer block is read at
offsets 0, 8, 24 for a live source and 0, 16, 24 for a direct source.

| Observation | Base | Prior bool::then | New Rust | #115 |
|---|---:|---:|---:|---:|
| Function bytes | 2,245 | 2,242 | 2,248 | 2,278 |
| Decoded instructions | 481 | 482 | 483 | 486 |
| Removed plus added lines | 193 | 188 | 175 | 0 |
| Live capture offsets in order | 0,8,24 | 24,0,8 | 0,8,24 | 0,8,24 |
| 20-byte reads | 1 | 2 | 2 | 2 |

The matched 84-byte sequence `0x2c7fdc9..0x2c7fe1d` occurs once at
object offset +68 and is absent from both prior objects. It includes the live
selection, shared indexed load, first address copy and position field reads.
The 56 bytes `0x2c7fe22..0x2c7fe5a` including the second copy occur at
+157. The prior bool::then also matches this second sequence. These are
diagnostics inside one unequal extent, with no separate coverage credit.

* At `0x2c7fdda` and `0x2c7fde4` the code reads the trailing four
  bytes then the first sixteen. They land at RSP+0xf0 and +0xe0. RDX
  points to +0xe0 at the scan call `0x2c80135` through slot
  `0x64e7f28` resolving to `0x2f063f0`.
* At `0x2c7fe36` and `0x2c7fe40` the same two reads feed +0xd0 and
  +0xc0. The LEA at `0x2c7ffe0` supplies +0xc0 to the second word of
  the lazy capture at +0xa0. Calls at `0x2c80013` and `0x2c80023`
  bind to `0x2db67b0` and `0x24226c0`. See also the existing
  [lazy constructor comparison](../RE-001-node115-l1map-lazy-constructors/).
  The cache receives the later copy despite being called first.

The inferred Rust model filters with NonZeroI64, retains an owned address
for liquidation and independently copies from the borrowed address into
source resolution. This explains the observed reads without requiring
mutable user data. It does not establish the original Rust signature.

## Comparison and controls

The historical line metric uses the prior reproduce.py and GNU diff. It
elides symbol comments, RIP-relative displacements and direct numeric
call and jump destinations. [verify.py](verify.py) separately validates
branch boundaries, identifies the actual ELF relocations and resolves
every reference for the interpreter. With different extents both raw and
placed comparisons fail. No shared relocation mask, truncation or padding
is used. The already registered standalone row at `0x514d080` retains
its batch-3 object hash and 2,071/2,259 raw bytes. Filling its 47 RELA
fields from the reference operands reproduces all bytes as a regression guard.

The filter has 43 four-byte PC32, PLT32 or GOTPCREL fields with addend -4.
Each gets binding plus addend minus field VA. The 44 target references
supply observed helper and data roles, so this is a reference placement.
The target uses a separate scalar million load and the opposite constant
lane for the scale pair. The object uses its own (1e6, 0) at the private
simulator address 0x7000000, verified against its compiler pool. This
address has no assigned target location. Both 256-entry power tables
were checked independently. The arithmetical meaning of the row lanes
follows [batch 3](../RE-015-node115-info-api-identity-batch-3/).

[traces.py](traces.py) uses tools/x86_115.py on the two separate code
streams. The shared decoder rejects the MOVLPD load at `0x2c8037b`
and the object's MOVHPD form. For those two checked memory operands only,
the fixture uses the existing equivalent low or high 64-bit copy operation.
No shared decoder change. Helper calls use synthetic contracts for a cache
value of -37, scan Some(3.25), empty tier range, returning overflow report,
successful allocation, copy and drop. Panic paths stop at the helper call.

- Fifteen fixtures agree on capture and address reads, helper arguments
  checked by the hooks, event order and the defined result. They visit
  401 of 486 target instructions and 398 of 483 compiler instructions.
  Cases include both signs, zero, i64 endpoints, wide division, saturated
  arithmetic, absent prices and scale boundaries. The compared row ends
  at +136 inclusive. Inactive Option payloads are cleared and trailing
  padding excluded. Pointers are synthetic. The coin contents are checked.
- The native debug build replaces three return stubs in a fresh myerr copy.
  It also filters surrounding flat sentinels with out-of-range asset keys.
  Nine rows agree on coin and numeric fields including f64 bits, two flat
  cases return nothing, and four failures agree at panic classification
  only. The two code interpreters additionally compare panic locations.
- Each of 20 bytes was perturbed separately on each of the two reads of
  a live cross fixture. All 40 probes distinguish the base object's reused
  read. These are in-memory data-flow controls. No alias mutation is
  asserted possible in safe Rust. Two independent stack-pointer substitutions,
  a size offset fault and two output displacement faults change the result
  or events. Shifting each binding by one fails decoded destination equality.

## Scope and open work

The mapped inventory lists the closure under info-api. The seed list is
empty. The local byte index and all listed shards on the original base
and again at `b796ac147b2f6bf74a207912dc972869861e0ea7` contained
590 first-party and 58 dependency info-api rows, with no overlap at this
closure. One read during shared checkout updates saw an incomplete index.
The successful recheck used the same revision before and after the scan.
Intervening #3921 work concerned open orders. The paired extraAgents
reader and request-name lookup, prior integer-response comparisons,
standalone builder and all neighboring callees receive no new credit.
No network, live PR inspection, ownership transfer or registry edits.

The size still stays in a register across the initial test. The new stores
pair +0x40/+0x48 and +0x50/+0x58 where #115 pairs +0x48/+0x50 between
two scalar stores. An exploratory explicit SIMD pair increased the diff to
369 lines. A generic borrow applied to both paths also regressed the
standalone builder. Neither is used. The next question is which source
layout lets LLVM select the middle pair while preserving both address
copies. Helper bodies, nonempty tier paths, unwinding, allocator and
vtable identity, wire output and live state integration remain open.

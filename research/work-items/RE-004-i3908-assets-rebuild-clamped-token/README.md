# RE-004 #3908: close the clamped token-scaling composition

Component: assets. Sole target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source snapshot and focused ownership/seed records are in `observations.json`.
New code is MIT; the small map reconstruction is reused from the MIT
`RE-004-i3908-spot-meta-and-px-diff` harness. No gate or additional byte-coverage claim.

## New gap and implementation

The earlier 305-byte caller comparison at `0x3c49220` supplied opaque
`Some(qty)` and zero-returning stubs for multiplication and fallback. The
independent helper packets did not test this caller with both real helpers.
This increment replaces that composition gap with an integrated
`SpotMeta::token_scale_clamped` API, a sorted ring/tree parameter map, and a
native-layout comparison adapter with **no scaling or lookup stand-ins**.
The existing rounded-ratio work is not repeated. Prior observations and byte
windows remain unchanged. The caller and helper byte coverage already exists;
this packet claims new composition validation and the owned logical API only.

The map at metadata +0x288 selects a parameter. A missing key calls
`0x3c49360`; a present zero stays zero. The fallback uses token zero's wei
precision minus the selected token's size precision. The call to `0x434f660`
then applies the selected token's own wei/size scale, with token-zero bypass
and early truncation on product overflow. The returned value replaces the
quantity only on arithmetic success and **strictly below** `u64::MAX / 100`.
Equality, larger values and arithmetic failure preserve the original quantity;
successful zero remains zero. Metadata failures are still failures, including
for a zero quantity. The logical API maps native panics to `MetaError`.

The parameter map is a separate argument because the integrated `SpotMeta`
is a logical projection; it does not claim the complete native object layout.
Ring entries must be sorted with unique keys, as for the observed binary-search
container. Native opaque padding is not claimed as recovered fields.

## Static evidence and actual comparison

Coordinates are original ELF VAs. Replay authenticates the full ELF, parses
actual `.eh_frame` FDEs, decodes complete bodies and verifies their pinned hashes:

| Role | Original complete range | Target bytes |
| --- | --- | ---: |
| Caller | `0x3c49220..0x3c49351` | 305 |
| Ring binary search | `0x45547e0..0x4554901` | 289 |
| Missing-parameter fallback | `0x3c49360..0x3c49433` | 211 |
| Multiply/floor | `0x434f660..0x434f789` | 297 |

`observations.json` preserves compact original bytes and exact source-input
hashes (three method subsets, the small arithmetic file and the new map file).
It does not pin a changing shared crate or registry. `offline.log` records
CFG edges, actual call and Location destinations, compiler-body hashes and
raw comparisons where extents agree. The caller's three edges resolve to
ring search, slot `0x64e7168` -> fallback, and multiply. All four compiled
bodies use the actual authored implementations. Target metadata fields and
panic Locations remain visible in the raw bytes and reference records.

Two independent rustc builds produce identical executables. Complete decoded
instruction sequences agree after replacing internal branch addresses by
instruction indices and external calls by **individually resolved callee
roles**. RIP-relative Location references retain register roles; their authored
filenames/coordinates differ. Calls to unwrap/subtraction panic implementations
are role-bound, not body-equivalent. Ordinary operands are compared verbatim.
No bytes are patched or transplanted. This is a precise semantic/CFG comparison,
not arbitrary register renaming or a relocation-qualified byte-identity claim.

The linked caller is **304 bytes**, versus target **305**, because the fallback
GOT call becomes direct. Earlier object trials yielded 588 bytes with a single
codegen unit, then 306 with both calls indirect; an extern-C trial yielded 310
and was discarded. The final Rust ABI build preserves the real function pointer
ABI and real callee implementations. The mismatch is retained, never truncated,
padded or counted as raw identity. Panic routines, native exception metadata,
complete object layout, all callers and whole-node identity remain open.

## Offline behavior and controls

The corpus compares the native adapter and integrated API, each with ring and
tree maps: **71,342 fixtures, four implementations per fixture**. It includes
all 65,536 size/wei byte combinations, decimal powers 0..19, u32/u64 edges,
product overflow, early truncation, strict-cap neighbors, present zero versus
missing entries, empty metadata, huge/out-of-range tokens, token-zero bypass,
map sizes through 200, wrapped ring storage and multi-level trees. Only authored
Rust runs; the target is read as data. The independent Python oracle uses wide
integer arithmetic and an explicit lost-remainder term.

Semantic mutants are rejected: wide multiply/divide (1,189 cases), inclusive
cap (9), and treating present zero as missing (226). Controls mutate the original
cap, bound condition, call target and two decimal-field operands while bypassing
the outer digest; each is rejected. Altered instruction signatures, extent and
callee role also fail. Native panic details are deliberately reduced to a single
error outcome in the behavioral corpus; logical error variants are not equated
with original panic payloads. Invalid native map memory is not constructed.

## Reproduce and verification

From repository root, no required arguments:

```sh
p=research/work-items/RE-004-i3908-assets-rebuild-clamped-token
python3 -B "$p/replay.py" > work/clamped-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo test --offline --locked -j 2 --manifest-path src/node115-assets/Cargo.toml
make doctor verify
make reproduce
git diff --check
```

Requires installed rustc 1.95.0, Cargo, Capstone 5.0.7, pyelftools 0.33 and the
existing offline dependencies. Flags: edition 2024, `-O`, overflow checks,
256 codegen units, ThinLTO for the comparison anchor; Cargo builds use at most
two jobs. Transient output stays under `work/`. `checks.txt` records actual
results, including a second absolute-root replay with only this packet, the
required source dependency closure and a read-only target hardlink. No prior
packet, historical git object or shared registry is required by replay.

Remaining: the caller's one-byte linked call-form mismatch, panic/unwind identity,
metadata construction and map mutation invariants, full caller integration and
whole-node identity. Next work should recover the parameter map's producer and
its update rules before embedding this logical API into a live metadata owner.

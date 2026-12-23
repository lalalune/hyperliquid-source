# RE-009 #3923 · Live HashSignatureTracker record

Component `abci`. Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `435cc5d468`. Static comparison only. Can one Rust record path reproduce both
complete live functions, including their cleanup code?

## Evidence

Each row covers one indexed `.eh_frame` FDE, 260 instructions and one whole compiler
STT_FUNC. Addresses are ELF VAs. The two report calls use the tracker Locations
`0x643b2f0` (107:28) and `0x643b308` (123:32) in `l1/src/abci/hash_signature_tracker.rs`.
This agrees with the [own-location attribution](../RE-009-node115-abci-inventory-v2/inventory.tsv).

| Direct call inside caller | FDE and interval | Tag | Prior / insert / advance |
|---|---|---:|---|
| 0x283ae93 in 0x283ad10 | 0x1137524 [0x27606d0,0x2760bbc) | 10 | 0x2bafce0 / 0x28aeac0 / 0x27605d0 |
| 0x294ff53 in 0x294fdd0 | 0x11375bc [0x2760bc0,0x27610ac) | 11 | 0x2baff80 / 0x28b2f10 / 0x27604d0 |

[The object bytes](bodies.bin) differ only at +0x297 and +0x441, the two event immediates.
Each build matches just its own target among all 11 indexed 1,260-byte FDEs. Per function
1,189/1,260 bytes are equal raw. All 1,184 bytes outside the 19 four-byte RELA operands
are equal. [The comparison](census.json) preserves raw difference offsets, target and object
digests, bindings, locations, helper checks and both frames. Only PC32, PLT32 and GOTPCREL
fields with addend -4 are excluded. Placing these using the measured destinations gives
exact equality. This checks operand placement and assumes the captured link addresses.

## Implementation and controls

[boundary.rs](boundary.rs) reuses the project [tracker boundary](../RE-009-node115-abci-maintenance-identity/tracker_boundary.rs),
[transition probe](../RE-009-node115-abci-vote-identity/transition.rs) and L1Map.
The [previous live candidates](../RE-009-node115-abci-vote-identity/README.md) measured
1,256 and 1,262 bytes. The new code binds the height and digest together before reading
the block. Insertion takes a temporary digest and the checked option through `take()`.
Scoping replacement within the Boolean expression lets both exits share the result
word store at +0x479. The failure arm selects 0x95 at +0x492. Success stores 0x1a2
with the flag at output +2. These Rust ownership choices reproduce the instruction
schedule. Source-level names and the mutable temporary remain hypotheses.

Each comparison rejects both adjacent extents, flips every fixed byte separately and
redirects each operand. All 38 redirected operands pass the byte mask and fail destination
checking. The [earlier evaluator](../RE-017-hash-signature-record-115/README.md) with
stubbed calls independently exercises the marker, membership check, empty result,
replacement and report branches. Replaying it regenerated all five records byte for byte
with zero mismatches on 2,763 cases per body, 30 killed mutants, two unreached and zero
surviving reached mutants. That evaluator checks normal paths with modeled callees.

The callback in the insertion probe preserves a potentially unwinding edge. Returning
`black_box(None)` directly instead kept the first code match but dropped the LSDA entry
(673,408,0,0). Both final LSDAs match all seven sites and raw table bytes. The CFA
programs agree after the repository decoder removes four extra trailing DW_CFA_nop bytes
from each object. The CIE matches after pointer resolution. The personality comparison
uses the decoder's existing mapping of 0x5cad7b0 to rust_eh_personality.

## Reproduce

From the repository root on x86_64-unknown-linux-gnu with the lockfile dependencies cached.
[build.sh](build.sh) uses the existing RE-010 L1 harness lock for tikv-jemallocator 0.6.0,
Rust 1.95.0, three codegen units, ThinLTO, opt-level 3, overflow checks and import limit 160.
[offline.log](offline.log) records two separate builds, tool versions and the raw results.
The captured executable is only read as data.

```sh
p=research/work-items/RE-009-node115-abci-live-record
bash "$p/run.sh" > work/live-record.log
diff -u "$p/offline.log" work/live-record.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_hash_signature_record_115 tests.test_register_census_delta
python3 -B tools/hash_signature_record_115.py --out work/live-record-cases
for f in cases.tsv mutants.tsv locations.tsv calls.tsv summary.json; do
    cmp "work/live-record-cases/$f" "research/work-items/RE-017-hash-signature-record-115/$f"
done
```

For initial registration use `bash "$p/register.sh"` followed by `make catalogue` with
the packet staged. The delta checker runs on a scratch registry and only the two new
rows go into fp-abci. No additional helper credit or gate change.

## Limits

The 253-byte advance wrappers also match outside their fields. The local status drop
(205/755), prior probe (37/666), insertion probe (191/6121) and entry drop (144/362)
differ in extent. See the separate [prior](../RE-009-node115-abci-live-prior/README.md)
and [displaced entry](../RE-009-node115-abci-vote-identity/README.md) results.
The object report descriptors point at boundary.rs 63:9 and 75:13, so the underlying
Location data differ. The GOT slots, memcmp import and resume PLT are checked as
destinations. The validation, reporting, allocator and unwind callees are outside
this byte claim. No vtable is identified in these operands. Replay variants, complete
block application and integrated ELF identity remain open. Next compare the two
6,121-byte insertion functions and their handling of displaced rows.

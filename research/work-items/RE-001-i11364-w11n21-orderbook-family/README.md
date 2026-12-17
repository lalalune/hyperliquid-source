# RE-001 #11364 / #3929: orderbook family unwind correspondence

- Component: orderbook; worker 21; static Linux x86-64 analysis only.
- Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference checkout: `d448906aa8ddf1433cf75a57e8d4757c278f0a54`, coordinator/w11 snapshot. No fetch or network operation.
- New question: can the largest listed unbuilt orderbook packet and its related lifecycle build supply the missing full-function unwind/exception-table correspondences?
- Status: observed compiled-code and unwind correspondence; no new implementation coverage or acceptance-gate credit. Existing semantic reconstructions are reused, not rediscovered.

## Selection and provenance

`selection.json` freezes 80 ELF virtual starts absent from the reference bulk `results.tsv`.
They are the 51 `not-built` windows attributed in `open.tsv` to
`RE-006-i3915-orderbook-relocations-wave1` (the largest listed orderbook family), plus
29 attributed to `RE-006-node115-orderbook-fde-rebuild`. No address from the worker's
prior ownership-tree materialization packet is selected. The reserved address and
margin-tier source are not used.

The existing independently authored MIT Rust is reused directly from
`RE-006-node115-orderbook-fde-rebuild/{lib_pie.rs,lib_jem.rs,stubs.rs}` and
`RE-006-node115-stream-e1-thinlto-byte-matches/main.rs`. No captured source or code
bytes are transplanted into a candidate. All input source and comparator hashes are
in `selection.json`. No existing evidence or shared registry is changed.

## Results and raw observations

`results.json` retains every selected start/end, existing ownership label, target
code digest, compiled symbol, object digest, source body digest, actual relocation
fields, raw differing code offsets, FDE order within its object, full CFA/CIE bytes,
resolved personality, LSDA bytes, type entries and decoded call-site rows.

The normal packet recipes bind all 80 complete functions by code equality outside
object relocation fields. Their unwind results are 79 exact and one padding-only.
All 24 present exception tables are exact; the other 56 have no LSDA on either side.
The comparison includes range, CIE, personality, CFA, LSDA and type identities.

The remaining padding-only case is the complete function `0x46deb90..0x46decad`,
285 bytes, existing label `pair::pair_values`. With the original 256-codegen-unit
recipe it is FDE index 0 of 1 in `ob_pie...cgu.16.rcgu.o`. Its CFA ends in four more
zero bytes than the target. A source-only rebuild of the same `lib_pie.rs` with
`-C codegen-units=1 --emit=obj` puts this function at FDE index 16 of 65. The complete
code still binds and all compared unwind fields now equal the target, without
stripping or editing any bytes. Both candidates are retained. This demonstrates
unit-position padding for this candidate; it does not recover the target's original
CGU membership or source partition.

Concrete LSDA example: `0x25da200..0x25da3d7` (existing label `modify_order_sz`)
has identical call-site tuples `(start,length,landing-pad,action)` in both objects:
`(158,9,444,0)`, `(167,280,0,0)`, `(447,10,465,1)`, `(457,14,0,0)`.
These are byte offsets from the function start. The second cleanup call range has
action 1, and the exact type/action bytes are preserved in the JSON. This is a
static cleanup-table observation, not an executed panic or ownership-behavior test.

## Replay and controls

From repository root, no arguments are required:

```sh
python3 research/work-items/RE-001-i11364-w11n21-orderbook-family/replay.py
```

Requirements: Python 3.12.3, installed rustc 1.95.0
`59807616e (2026-04-14)`, GNU Linux x86-64 linker/binutils 2.42, and authenticated
local target. No external crates or downloads. The replay uses a temporary directory
inside this packet and removes it on completion. It compiles and statically parses
objects; it never executes the target or the generated Rust programs.

Build recipes are the hash-pinned existing `census.build()` and the explicit
commands in `replay.py`: opt-level 3, overflow checks enabled, edition 2021;
PIE library with 256 CGUs; the existing allocator-shaped ThinLTO recipe for jem;
ThinLTO and save-temps for Stream E1. The only added build variant changes the PIE
library to one CGU and emits an object. The allocator shim and unresolved extern
link are inherited analysis devices, not a recovered production allocator/link.

For every code-bound candidate the replay checks truncation, first and last
unmasked-byte corruption, and a positive relocation-field mutation. It separately
corrupts range, CFA, CIE, personality and LSDA against the real target record.
Malformed/truncated LSDA encodings must be rejected. It requires all final windows
to have an exact candidate and asserts the specific four-byte padding difference
and last/non-last FDE positions. Controls are reported in `results.json`.
These controls validate the comparison boundary; they are not orderbook behavioral
fixtures. Two complete independent builds are compared in `double-build.log`.

Only actual object relocation operands are ignored in code binding. The shared
unwind comparator resolves LSDA pointers to selected tables, personality pointers
to routine identities and type pointers through DW.ref slots, as recorded by its
pinned implementation. Initial addresses and linked pointer encodings are not raw
object equality. Padding is not silently removed from the original result.

## Validation and limits

`make doctor verify` passed before selection. Doctor reported analysis ready,
exact rebuild not ready, no Ghidra, and missing rustc 1.94.1; rustc 1.95.0 is present.
`reproduce.log`, `checks.log`, `catalogue-check.log` and `verification.log` retain subsequent check output.
`make reproduce` passed. The repository-wide `make test catalogue-check` was explicitly
stopped during suite 26 of 3,200; `checks.log` is partial, not a passing suite claim.
The separate `make catalogue-check` failed on the pre-existing evidence digest for
`RE-007-i3916-risk-tier-by-leverage/records.json`. That file has no working-tree
change and was not edited here; no shared repair was attempted. Packet-local replay
and corruption controls passed twice with identical complete reports.
Final `make verify` passed (artifact authentication, imported-source pins and packet manifests).
`catalogue-baseline.json` confirms the mismatching evidence equals HEAD.
The final manifest binds this packet; `git diff --check` is run before commit.

The new result closes missing *unwind comparisons* for these selected existing
code matches. It adds no new Rust semantic recovery. Call-target identity, data,
vtables, helper closure, actual panic behavior and whole-node equivalence remain
outside this packet. Multiple symbols can share code outside relocations; every
matching twin is retained and names are not identity proof. Existing labels are
attribution leads, not fresh ownership proof. No progress or registry changes.
Next: apply the same full-code binding to the still-open workspace ThinLTO family,
keeping any call-site segmentation disagreement separate from padding.

New packet code and documentation: MIT, under the repository license.

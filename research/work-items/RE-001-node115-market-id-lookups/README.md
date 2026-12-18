# RE-001 #3929 · Outcome and question ID admission

Linux x86-64 hl-node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 1b5e74fa7d. Five full .text FDEs with empty s3 ledger attribution.
First-party allocation to risk for the spot outcome and question metadata
checks, consistent with node115-risk-question-sets and node115-risk-outcome-rmp.
Generic IndexMap helpers are dependency support only. No gate change.

## Observations

Hexadecimal ELF VAs, ends exclusive. The selected callers use indirect calls
through R_X86_64_RELATIVE slots. census.json records the six bytes at each
site, the complete target bodies, comparison fields, helper addresses and
unwind programs. The verifier decodes from each caller FDE start.

| FDE | Parent and site | Slot | Map offset | Key offset | Raw | Outside calls |
|---|---|---|---|---|---|---|
|469b020..469b0ad|3c09c90 at 3c09eb1|64e9608|90|98|134/141|133/133|
|469b0b0..469b13d|283b5b0 at 283b70a|64e69d8|d8|98|134/141|133/133|
|469b140..469b1ca|3c09c90 at 3c0a024|64e9610|d8|70|131/138|130/130|
|469b4b0..469b53a|283b5b0 at 283b99d|64e69f0|120|70|131/138|130/130|
|469b730..469b7d8|38e6d40 at 38e74b0|64e9580|120|70|158/168|156/156|

RDI points to the result, RSI holds the ID and RDX supplies the state view.
The map length at +16 selects empty, singleton or general lookup. The singleton
compares the ID with a qword relative to the pointer at +8. General lookup
passes the words at +56 and +64 and the ID to 47172c0. Its return and the
address of a temporary key go to 3ed2280 for outcomes or 3ed2b10 for questions.
A return of one in RAX admits the ID. For the first four checks each hit stores the ID at result +8
and writes tag 418. Misses write only a u16, 252 for outcomes or 253 for
questions. This also corrects the missing-ID payload interpretation for the
settlement calls in RE-010-node115-outcome-handlers. RE-010-i3912-user-outcome-fields
previously showed the selective stores for the two UserOutcome calls.

At 469b730 the unsigned ID must be below the qword at +1b0, or the
function returns 253 without touching the map. A present question gives
255. On absence it constructs a local tag 253, calls 46ec470 at 469b7b8,
then returns 418 with the ID at +8. The caller checks 418 at 38e74b6 and
reads the payload on success. That caller also invokes the positive question
check at 38e740a. The cleanup reads the tag and dispatches 253 via index 13
at 7d887c to the pop/return sequence at 46ec62a. No payload is read there.
The same bound and map offsets occur in the settledOutcome lookup described
by RE-001-i11361-w14n41-question-lookup.

## Inference and scope

The caller paths in those packets identify settlement authorization and
UserOutcome checks. The two views differ by 72 bytes. Market and Spot are
local names for these projections. The choice of metadata ownership follows
the checked record types and their reuse across both paths. Repeated offsets
alone would be ambiguous. The map at d8 takes different probes in the two
views. The outer functions construct node-specific success and error results.
No source-level module path, full state layout or exact IndexMap release is
established. Settled means below the bound and absent from the live map here.
No historical record is fetched. The projected Error enum models 112-byte
storage and a niche for Ok at 418. Its opaque variants and last discriminant
are layout hypotheses.

## Implementation and controls

Independent MIT Rust, direct rustc object, with external Rust ABI boundaries
for hash, both probes and shared error destruction. The test-only replies check argument order, map
selection, empty, singleton, two-entry, zero and maximum ID behavior, the exclusive upper bound and temporary cleanup counts.
No stub is linked into a measured body. The compiler option for static
relocation models local calls and is a probe choice. The node is read only.

Two builds produce identical objects. The five distinct functions give
688/726 raw agreements and 682/682 outside eleven compiler R_X86_64_PLT32
fields of width four and addend -4. Zero raw-equal and five relocation-qualified.
The destination of each call is checked separately. A bit flip at entry fails
comparison. A bit flip in each operand survives masking and fails the destination
check. Borrowing the incoming ID directly produces 137 and 134 bytes instead
of 141 and 138 for the first four. This edit leaves the fifth body unchanged.
Changing the upper bound from exclusive to inclusive changes only byte 26
of the fifth object from 73 to 77 hex. The full control is in census.json.
All five CIEs match and none has an LSDA. Four CFA programs agree byte for
byte. The object for 469b4b0 has four extra trailing DW_CFA_nop bytes.
A one-byte shorter unwind extent fails.

The checker also reads the original unlinked bodies from the wave 3 ThinLTO
and wave 20 vendored censuses. Hash agrees at 367/367 and each core probe
at 212/212 outside its own fields. The shared Error drop object from
RE-001-i3925-vaults-error-drop at 42320d0 also agrees at 46ec470 outside
its 16 fields (778/778). None of these helpers receives new credit. Transitive helper destinations, integrated
linkage, full type recovery and whole-component coverage remain open.
An earlier explicit cleanup with a single hand-tagged admission enum
produced 158 bytes for 469b730. Using Result and Drop makes the compiler
manage the temporary. The next question is whether this projection also
reproduces the nested borrowed answer at 469b1d0.

## Reproduce

Repository root, Linux x86-64, Python 3.12, Capstone 5.0.7, rustc 1.95.0
(59807616e, LLVM 22.1.2). census.py runs the Rust test and two clean builds
with --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=1
-Crelocation-model=static --emit=obj --crate-name market_ids. No Cargo graph.

```sh
p=research/work-items/RE-001-node115-market-id-lookups
python3 "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/register.py"
python3 tools/byte_window_overlaps.py
```

For generation use census.py --write, register.py --register and make catalogue.
Only the five new windows enter fp-risk.

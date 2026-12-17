# RE-001 / #11355 / #3929: copy-to-source destination table (worker 14)

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The bounded question is which unregistered, relocation-normalized FDE copies
can reuse a registered source excerpt with **all decoded destinations checked**.
This is static evidence, not a source implementation or registration request.
Only this new packet is changed. New analysis code is independently authored, MIT.

## Measured result

- 135,313 `.text` FDEs; 111,796 pinned registered windows.
- 22,523 fully decoded unregistered FDEs; 2,881
  considered extents (registered and unregistered together) excluded by decoding.
- 2,673 selected pairs, 636,138 candidate bytes.
- **408 accepted pairs / 28,661 bytes**; 2,265 rejected pairs.
- Accepted target-to-target pairs: 290 raw-equal,
  118 normalized-only. These are not new raw source-build claims.
- 36,011 decoded control/data sites and 11,398 recorded relocation rows checked.
- 5,346 fast/full-decoder agreements,
  2,673 nonmasked-byte corruptions rejected, and
  124 real displacement corruptions rejected despite unchanged normalized hashes.

`pairs.tsv` is the readable decision index; `pairs.jsonl.gz.hex` is the deterministic,
compressed detailed table stored as hex text (hex-decode, then gunzip to obtain
one JSON object per line). Hex storage keeps this evidence in the Git commit
without the repository-wide `.gz` Git LFS filter or an external upload.
`samples.objdump.txt` independently decodes representative accepted/rejected
pairs with GNU objdump. Rejection reason counts overlap; see `measurements.json`.
130 selected originals fail source byte qualification themselves: registration
alone does not mean their existing comparisons match, and this packet does not
promote such a source. No registry inconsistency is inferred from that fact.

## Inputs and scope

The registry and its referenced source excerpts/relocation records are read
with `git show` at fetched `origin/main` commit
`55710c1d70090f32f07ae1040f0c28e1297a34e4`. The working checkout baseline is
`4aff42dfd8e48a13b10ce13bea20dcf475b1c31a`; no pull, merge, reset, switch, or
prior-commit amendment is performed. The authenticated target in the checkout
supplies bytes and `.eh_frame` records. `tools.json` pins the parser/comparator
file hashes and records analysis tool versions. All addresses are ELF VAs;
file offsets are derived from the ELF `.text` section, not guessed rebases.

The existing upper-twins packets and their rule-(h) retirement were inspected.
They leave differing masked destinations unresolved; their old ownership
inferences and qualification claims are not imported as facts. This packet
rescans the pinned registry rather than assuming the issue's historical 1,057
count is still current. It does not recover that historical candidate list.

## Reproduce from repository root

```sh
python3 research/work-items/RE-001-i11355-w14-copy-destination-table/replay.py
```

Default replay recomputes each selected pair and all controls, compares the
result with `pairs.jsonl.gz.hex` and `measurements.json`, and writes nothing. The
source commit must remain accessible in Git. No compiler, captured executable,
network, registration, or external service is used.

Full discovery and recording (writes only this packet):

```sh
python3 research/work-items/RE-001-i11355-w14-copy-destination-table/replay.py --discover --record
```

Discovery considers all nonempty `.text` FDE extents and registered windows
with exactly matching FDE bounds. Any overlap with an existing registered
window excludes a copy candidate, including overlaps with extent-mismatch
records. Fully decoded candidates are grouped by length and normalized body
SHA-256. Normalization zeros only four-byte direct branch immediates and
RIP-relative displacements. Other bytes remain unchanged. Short branches are
not masked but their destinations are checked. Unsupported address/control
forms and incomplete decoding are excluded and counted. FDE ranges are unwind
extents, not independently proven complete function boundaries.

Each candidate selects one registered body: prefer agreement of all decoded
destinations, then the lowest original VA and stable window ID. The number of
alternative source starts is retained in `selection.json`. Rejected selections
do not prove that every alternative source would also fail qualification.

## Acceptance and attribution

`pairs.jsonl.gz.hex` is the machine-readable pair table. Each row includes copy bounds,
registered source-window ID and start, source path/offset/digest, original
component and dependency fields, body hashes, explicit decision/reasons, and
individual decoded sites plus original relocation rows. Instruction hex at
each site supplies compact raw evidence without duplicating whole bodies.

An accepted row requires:

- Equal normalized bodies and matching decoded operand positions/kinds.
- Each destination is the identical ELF address, or an internal direct branch
  at the identical offset inside the two bodies. RIP-relative data at different
  addresses is rejected even if some contents happen to match.
- The original registered target digest and the source excerpt digest/extent
  both verify. The source excerpt qualifies against both original and copy
  through the repository comparator using its recorded relocation list.
- Every recorded relocation is a supported, unrelaxed PC32/PLT32/GOTPCREL(X)
  field mapped to a decoded four-byte operand. Unsupported forms are explicit
  rejections; no relocation is silently omitted.

The label means **copy of the registered window**, never a recovered generic
type. Component/dependency attribution is inherited directly from that window,
not from nearest-neighbour addresses or caller guesses. These inherited fields
preserve the source registry's allocation; they do not independently prove an
original crate/type beyond its existing evidence.

Differing callees/data are recorded as rejection under this packet's strict
reuse criterion. This is not a claim that compiled-body reuse with a
"callees differ" label is prohibited. Such registration remains the
coordinator's decision. No recursive equivalence or two-level referent
heuristic is substituted for exact identity in accepted rows.

## Checks and limitations

`make -j2 doctor verify` and `make -j2 reproduce` ran offline with verbose logs
under `work/worker14/i11355/`. Default replay compares fast and full detailed decoding for both sides, and validates source digests, FDE
bounds, every site and relocation row, and deterministic table reproduction.
It also flips one nonmasked byte per candidate and changes a real masked
four-byte destination in eligible accepted copies. The latter must retain the
normalized hash yet fail the destination check. Mutations remain in memory.
No target binaries are executed or rewritten.

This does not establish whole-program equivalence, independent source-build
reproducibility, generic type identity, exception/LSDA equality, indirect-call
closure, vtable layout, or ownership beyond the registered source's attribution.
It does not search code without FDEs, partially covered FDEs, unequal-size
copies, non-PC-relative normalization forms, or excluded decode cases. It does
not automatically repeat after new registry waves. Baseline/final full-suite
and catalogue checks belong to the coordinator. No full-scope gate is requested.

The next step is coordinator review of accepted rows and targeted investigation
of the exact differing/unsupported sites in rejected rows, then a new discovery
run against a new explicitly pinned registry revision.

## Development negative result

The first full-discovery attempt stopped at `assert i.disp_size == 4` on an
unsupported Capstone operand encoding. The final decoder fails closed on that
case and records it among decode exclusions. No qualification was accepted
from that failed attempt. A subsequent slow all-instruction-detail discovery
was stopped and replaced by lightweight discovery plus full-detail replay.
Neither exploratory run changed a registry or any existing packet.

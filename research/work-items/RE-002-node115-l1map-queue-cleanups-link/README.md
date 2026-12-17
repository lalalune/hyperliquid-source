# RE-002 · Disjoint wrap_copy and queue cleanup references

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [preceding partial comparison](../RE-002-node115-l1map-helper-bindings-link/partial-comparison.json)
left 20 Rust alloc queue insertions with both wrap_copy calls unplaced.
This packet supersedes those rows only. Preserve its original negative
controls and all other unresolved fields. The twenty complete FDEs total
5,850 bytes. The unlinked Rust 1.95.0 sections matched 5,251, partial
placement matched 5,655 and the new placements match all 5,850 without
a mask. No entry dispatch, tree insertion or cleanup helper gains credit.

## Observations and local predictions

The replay checks the parent compiler sections again and reproduces
the preceding placements from their bindings. It does not use the
partial difference offsets to choose any field. Compute all twenty
[linked bodies](linked-code.bin) before comparing them with the ELF.
The method was developed on this artifact and uses local hypotheses.

* For each distinct wrap_copy compiler definition apply its named
  memmove relocations. Retain full matching helper FDEs within 512 KiB
  of the insertion. The union has 64 bodies, with 4–12 candidates for
  each caller. Exclude all twenty insertion FDEs from the direct-call
  survey. Decode prospective E8 and E9 xrefs in their full surrounding
  .text FDEs using Capstone 5.0.7.
* Eleven insertions work with a value whose cleanup calls a 938-byte
  helper. A separate caller of 302, 579 or 934 bytes references both
  a local wrap_copy and a 267-byte tree operation. The unique local
  candidate with that pairing supplies both wrap_copy calls. For
  each of the other nine, exactly one compatible local copy has no
  outside direct caller. Predict that copy. Unlike the failed
  substitution at `0x24ba180` and `0x57efdf0` in the prior study,
  this uses the full compiler callee section and external uses of
  every candidate. Unwind coverage and direct calls do not rule out
  other indirect or unframed users.
* Fourteen cases still need a tuple cleanup. The tree insertion
  paired with each queue by the separate dispatch has an uncredited
  call field at +356. Follow that call to the element cleanup. Look
  for a separate 308- or 388-byte FDE in the local 256 KiB region
  containing two stride constants of 56 and references to the same
  external targets. Its tuple cleanup must match the element's
  ordered external calls and access fields at +24, +32 and +40
  in place of +0, +8 and +16. The 297-byte form grows by one byte.
  Six pairings are unique. For four two-element groups, preserve
  the order of corresponding cleanup addresses. No measured queue
  operand establishes any of those tree calls.
* Six growth slots are still missing. Identify a corresponding
  first-region queue by the compiler and dispatch shapes, cleanup
  length, multiplicity of the external-call pattern and rank in that
  group. Use its earlier independently predicted slot and require a
  matching loader relocation.

## Validation

The [report](linked-comparison.json) records the 40 wrap_copy
references, 14 tuple cleanups and six growth placements alongside
the original 110 bindings. It retains the ambiguity sets, external
call sites, complete code hashes and unwind comparisons. All 170
individual perturbations by eight bytes fail in 173 bytes combined.
All 127 other wrap choices and eight swapped cleanups fail in 616
bytes combined. One-byte shifts fail for every FDE. Recheck CIEs,
CFI programs and 456 bytes of exception tables.

Sixteen of the original 48 helpers remain partial. They have 175 raw
differences in 44 unresolved fields comprising two growth slots,
14 recursive calls and 28 tree cleanup calls. This packet cannot serve
as reverse evidence for the same tree fields it consumed.

```sh
p=research/work-items/RE-002-node115-l1map-queue-cleanups-link
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Two saved ThinLTO object sets each reproduced all outputs using
`--objects`. An initial audit incorrectly expected partial-report
keys on exact rows. A corrected audit independently reconstructed
the archive from [compiler bytes](source-code.bin), checked all
20 target hashes and verified witness disjointness. Both focused
collection tests passed. The captured node was never executed.

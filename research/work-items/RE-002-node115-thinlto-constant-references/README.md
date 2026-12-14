# RE-002 · Additional ThinLTO data and local references

Linux x86-64 node 115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only. Which residual PC32 and GOTPCREL fields can
be linked from other compiler functions or the original data payload?

## Baseline

Use the 541 objects from the ten locked harnesses documented in the
[external slot packet](../RE-002-node115-thinlto-external-slots-link/).
The original and fresh builds reproduce all object digests, all 3,423
sections and the two outputs here. Input registry SHA-256 is
`28ff468840fd63e7676a52c7ddf06558bda382e928eee09220c11b2cb5d0b0e9`.
Sixteen older partials are already exact in that registry. Reserve
another ten addresses for separate JSON and Tokio studies. That leaves
1,513 of the 1,539 earlier partial bodies. Record indices use the same
five-census concatenation as the external slot study.

## Placement evidence

* 762 anonymous PC32 operands use 24 names. Require the full compiler
  `anon.*.llvm.*` name, at least two other complete matching functions
  and unanimity across all their occurrences. Read those operands from
  linked source bytes after checking each entire peer FDE. Peer identities
  and offsets appear in the report. The data behind those inferred
  addresses is separate from instruction-byte agreement.
* 358 literal addresses require a single exact occurrence of the object
  payload in .rodata. The comparison includes all bytes of each selected
  constant, including terminators when the compiler section uses them.
* 151 descriptor references require one matching 24-byte entry in
  .data.rel.ro, its R_X86_64_RELATIVE pointer, identical payload in
  .rodata, and the original 16 trailing descriptor bytes. No vendor path
  rewrite, line renumbering or package version substitution.
* 148 local references require a separate unique same-size helper FDE
  matching the entire compiler function outside its own four-byte
  relocation fields. The helper has at least twelve fixed bytes. For
  the 109 GOT references also require a single matching dynamic slot.
  Helper masks are recorded in the report. These helpers receive no new
  coverage credit from this procedure.

The code constructs the plan before checking the measured operands. Each
prediction uses S + A − P with the actual object addend, including positive
addends on ten literal references. Report only the unresolved fields as
masks. Preserve the earlier external-slot body and the initial input.

## Negative results and limits

The discovery pass using local helper shape alone for PLT32 calls was
wrong on 40 fields, including the call at 0x5c784d0 + 201 and another at
0x15cfe10 + 253. Rewriting registry source names to an unversioned
vendor directory also produced false matches, including an HTTP source
path present in two versions. Neither rule is used. These are observations
from the same target. This study does not establish unique source versions,
a complete link, equivalence for masked helpers or any whole-node build.

All 1,419 selected fields agree. Across 456 changed functions, raw
agreement rises from 352,916 to 358,329 of 373,014 bytes. Five FDEs
match without masks, totaling 832 bytes. The other 451 have 3,925
unresolved relocations. Another 1,057 inputs have no accepted fields.
The tests independently check every displacement, referenced constant,
helper mask, dynamic slot, peer digest and stored body. A single changed
resolved field in each body must fail with all remaining masks enabled.

## Replay

Use the existing external-slot harness build instructions and set
`CARGO_TARGET_DIR` to the resulting build directory. Then run from the
repository root.

```sh
p=research/work-items/RE-002-node115-thinlto-constant-references
mkdir -p work/constant-replay
git show 187948841a92345f85c6771c61c1c3f9aa089de7:research/byte-windows.json > work/constant-replay/initial.json
git show 8ac839dff29b781b202f197b1ea51fc7bf0ed6f7:research/byte-windows.json > work/constant-replay/base.json
python3 -B "$p/rebuild.py" --registry work/constant-replay/base.json \
  --initial work/constant-replay/initial.json \
  --objects "$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m pytest -q --tb=short -vv tests/test_thinlto_{constant_references,external_slots,std_vendor_census,wave2_census,wave3_census,wave4_census,wave5_census}_115.py tests/test_node115_catalogue.py::CatalogueTests::test_dependency_bytes_do_not_count_as_first_party
```

By default compare both outputs byte for byte. Use `--output` with a
new directory to write the raw comparison and linked sections.

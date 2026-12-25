# RE-007 #3916 · part-risk-17 · TemplateRole JSON dispatch

Linux AMD64 node #115 only, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and evidence base `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
Risk assignment, exchange caller. Which of the three accepted identifiers
actually completes a value without a payload?

## Observed in original ELF virtual addresses

The seed list is empty. The catalogue's node115-dcopy-25d8cb0 has no
concrete type. Comparing its retained placed-differing.bin slice again
gives 786/843 equal bytes, 57 differences across 15 of 28 relocation
fields (offsets in offline.log). No masks, placements or new coverage.
The comparison ancestor at 0x29076f0 is an UnvalidatedTemplateRole decoder.
The five differing referents at +9a, +103, +123, +132 and +169 (hex)
include both identifier readers, a field list and two struct decoders.
The camelCase action schema would give the wrong names here.

verify.py checks eight indexed extents against actual PC-relative .eh_frame
FDE headers and disassembles them with Capstone x86-64 detail. It follows
direct branch edges and the two relative jump tables, treating calls as
returning and excluding exception edges. The retained risk-outcome-kind-codec-115
reader cases supply tag order for the two readers, cross-checked with
the RELATIVE name pool at 0x6432d68. See offline.log for raw instruction
hex, xrefs and branch destinations.

* 0x25d8d49 calls 0x1e21040. Table 0x5efff4 sends bare tags 0 and 2
  to the same error site with expectation "struct variant". Tag 1 takes
  the unit result path. Entry 3 handles reader failure.
* 0x25d8db2 calls 0x1debf40. Table 0x5f0004 selects 0x1e0c420,
  0x1e3e7c0 and 0x1e07570 via separate arms. The middle reader compares
  the four bytes of null. The caller checks for a closing brace at 0x25d8f06.
* The other two arms pass field lists at 0x6432d18 and 0x6432d28.
  Independent immediate comparisons inside the callees recover side_names
  and parent. Their one-element descriptors explicitly name TemplateRole
  and each struct variant. The matched keys reach tuple 0x1e41440 and
  string 0x1e41b20 respectively. The tuple calls the string reader twice
  in sequence. Helper identities use RE-010-alt-action-deserializers
  and RE-002-node115-json-string-visitors-link (string 352/352).

## Reconstruction and controls

The assigned crate's lib.rs previously provided only name/tag and lossy
byte handling. tests/adversarial_115.rs and tests/target_vectors.rs retain
six tests. Cargo.toml and Cargo.lock add optional json using existing
vendored serde 1.0.229 and serde_json 1.0.154 with raw_value and
unbounded_depth. Default builds still need only core and alloc at runtime.
The new TemplateRole::read consumes one slice value and kind() connects
it to the existing tags. String and [String; 2] are inferred Rust types.
tests/template_role.rs checks all bare tags, the struct diagnostic,
three consecutive object values and eight corruptions covering casing,
short/long arrays, element and parent types, null spelling, missing brace
and an extra variant. Six tests pass by default and nine with json.

The optimized read body is 5994 bytes versus the separate 843-byte
caller. Different inlining prevents a whole-body identity claim. The
object check instead resolves four PC32 field references and five
absolute data relocations for names and descriptors against target data.
No machine code is modified. This establishes bounded dispatch behavior,
not exact allocation, error positions, recursion limits, all accepted
forms, enclosing state ownership or oracle economics. No new window
to register. Candidate refinement for the coordinator is TemplateRole
at 0x25d8cb0 and the side_names tuple caller at 0x1e0c692. Next trace
the enclosing record. No gate changes.

## Offline replay

Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, Rust/Cargo 1.95.0.
From repository root with the existing FDE index, run

```sh
make doctor
make verify
p=research/work-items/RE-007-node115-part-risk-17-proof
python3 "$p/verify.py" >work/risk17-replay.log
cmp "$p/offline.log" work/risk17-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The script runs cargo +1.95.0 test -j2 --offline --locked with and
without --features json and cargo +1.95.0 rustc -j2 --offline --locked
--release --features json -- --emit=obj with release overflow checks
enabled, the assigned manifest and a temporary target directory under
work/. Only independent Rust tests run. No captured code execution.

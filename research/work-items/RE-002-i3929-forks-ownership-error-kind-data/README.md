# RE-002 #3929: distinguish Hyper error-kind layouts and close description data

- Component: RR02 private-fork provenance, node #115 only.
- Target SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `1183c359e`; independently authored Rust/Python and documentation: MIT.
- Scope: two complete description helpers, their full compiler-referenced data,
  and selected caller paths. No gate or registry changes; no new coverage claim.

## Missing proof resolved

The existing [description packet](../RE-002-node115-hyper-error-descriptions/README.md)
checks source fragments and the fork helper's code outside relocation fields.
Its verifier does **not** check the jump tables or returned string destinations.
The zforks census also matches two identical 138-byte `Error::Display` bodies
without resolving their different description dependencies. This packet supplies
fresh complete Rust builds and validates every outgoing edge of both helpers.
The previous worker-47 length, writer, callback and encoder-kind packets address
different functions; this does not repeat their comparisons. A pre-commit
fetch advanced main to `ee38fbde8`; the new RE-002 work concerns content-sequence
probes and does not overlap this packet.

| Independently witnessed owner | Description FDE, ELF VA | Kind byte offset | Outer table | User table |
| --- | --- | ---: | ---: | ---: |
| Private Hyper fork | `0x2e85e20..0x2e85fb0` | `0x10` | 16 entries | 11 entries |
| Vendor Hyper | `0x2e73950..0x2e73ad3` | `0x30` | 15 entries | 13 entries |

The fork has a separate outer kind returning `body write aborted`. The vendor
instead has a user-error entry returning `user body write aborted` and another
returning `dispatch task is gone`. Both have a nine-entry parse dispatch table
and a four-entry header string table. The two-byte enum representation uses a
nested header payload: values below four enter the header table, while the
remaining valid parse variants select the other branches. All compiler-emitted
entries, length words, literal bytes and branch destinations are checked.
Invalid enum representations are outside the Rust reference's domain; no
behavior for arbitrary corrupt discriminants is asserted.

Ownership is established through instruction-boundary consumer paths:

- Fork consumer `0x14cfefe` in FDE `0x14cfa80..0x14d00dc` loads slot
  `0x64e0190`, relocated to Display `0x2e85d70`. Its Location at the instruction
  `0x14d001d` names `z_forks/hyper-fork/src/proto/h1/dispatch.rs:619:29`.
- Vendor consumer `0x2a64d0d` in FDE `0x2a64be0..0x2a64e1b` loads slot
  `0x64e70b8`, relocated to Display `0x2e725e0`. Its Location at `0x2a64dcd`
  names the embedded `z_vendor/hyper/src/server/server.rs:794:37` path.
- Both complete Display FDEs contain two direct calls to their respective
  description helper, one per cause-present/absent branch. The JSON retains
  original instruction bytes and all four call addresses. Display's other
  formatting dependencies are outside this packet's comparison scope.

## Fresh compiler and data comparison

`model.rs` independently expresses the observed enum-to-string rules. Variant
names are explanatory names, not recovered private source. Its leading words
model only the observed kind offset; they do not reconstruct the other fields.
String constants come from the bounded static data observations. There are no
machine-code arrays, target-address constants, linker patches or imported
unlicensed implementation fragments in the model.

Two fresh builds per profile with Rust 1.95.0 produce identical objects. Across
**two complete FDEs / 787 bytes**, all **575 non-relocation bytes** match. The
fork matches 293/400 raw bytes; the vendor matches 283/387. Only actual object
PC32 relocation fields are masked: 108 and 104 bytes respectively. No instruction
rewriting, padding or body truncation is used. These flags demonstrate a
sufficient local compiler configuration, not the original node build profile.

The fork compiler body also equals the complete licensed Hyper 0.14.16 compiler
body retained by the [overflow census](../RE-002-node115-vendor-overflow-census/README.md):
SHA-256 `82474918d806d73b28bc0d75a6eeac066f149aa008e6b1130f8032433220b33e`.
Replay authenticates that archive, extracts its exact body and verifies the
source record as a separate attribution check. It does not download or rebuild
the historical upstream package. The vendor model's full body hash is
`b46b0676711e90ba8bf8c42c5857b6ea0128f3b90b389d33ed0c911d59dc2575`.

Compiler section/relocation records determine all data extents. For code jump
tables, replay resolves each target entry to the corresponding instruction in
the complete FDE. For relative string tables it compares each complete literal;
length tables and directly addressed strings are compared byte-for-byte. There
are 27/26 referenced data roots and 1,378/1,424 traversed data bytes for fork/vendor,
including indirect literals. These traversal totals are not global unique-byte
coverage. The helpers have no outgoing calls or unresolved data references.
Their code, both levels of jump tables, length tables and string payloads form
the complete bounded comparison graph. FDEs establish extents; decoded CFG
instructions and compiler tables independently validate branch destinations.

A separately compiled same-length `INVALID HTTP header parsed` variant preserves
all non-relocation code bytes but fails the literal graph comparison for both
profiles. Cross-profile builds fail complete extents (400 versus 387), retaining
the actual mismatches. Controls additionally reject all 575 unmasked code-byte
mutations, 212 masked displacement-byte mutations, 2,802 traversed data-byte
mutations, four truncated/extended extents and both swapped owner labels.
These are static comparisons, not execution or emulation of either ELF.

## Replay and verification

From repository root on Linux, with Python 3, pyelftools, Capstone and
`rustc 1.95.0 (59807616e 2026-04-14)`:

```sh
python3 -B research/work-items/RE-002-i3929-forks-ownership-error-kind-data/replay.py
(cd research/work-items/RE-002-i3929-forks-ownership-error-kind-data && sha256sum -c MANIFEST.sha256)
```

No arguments or network needed. Replay writes only to ignored
`work/worker47-round7/`, compares with committed observations, and leaves tracked
files unchanged. Compiler invocations are sequential: edition 2021, library
object, optimization 3, overflow checks enabled, with the recorded profile cfg.
No Cargo dependencies or target execution. The static `Image` parser is reused
from `tools/x86_115.py`; its interpreter is not used. The seed catalogue target
digest is checked; it contains no address seeds. Tool versions, source digests,
raw instructions, relocation records, table bytes, source/target differences,
FDE extents and file offsets are retained in `observations.json`.

`make doctor verify` and `make reproduce` passed; compact original results are
in `validation.log`, complete logs in `work/worker47-round7/`. Full-suite and
catalogue checks remain coordinator-owned. Early exploratory commands rejected
a missing Image constructor argument and an overlong guessed user-table bound;
the final checker uses compiler-derived extents, including 13 vendor entries.
The initial exhaustive corruption replay passed but repeatedly copied the whole
ELF; the final version mutates/restores one byte in memory and replays in seconds.

## Limits and next question

Observation: these two source-path contexts reach distinct complete helper/data
profiles. Inference: the fork retains the older Hyper error-kind scheme, while
the vendor has the later user-error scheme, consistent with the prior 0.14.16 /
0.14.32 provenance. This does not uniquely identify either private revision or
patch set. The original fields preceding the kind, all incoming callers,
Display formatter closure, unwind-record identity, whole-crate graph and final
placed ELF identity remain open. Next: recover the constructors that populate
the two differently sized error interiors and distinguish their extra fields.

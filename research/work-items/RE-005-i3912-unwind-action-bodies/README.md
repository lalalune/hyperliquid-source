# RE-005 · Exception paths in the fixed Action Wire body set

Issue #3912, component `action-wire`. The question here is whether independently compiled
Rust reproduces the linked unwind records, exception tables and cleanup exits of the
registered first-party Action bodies.

The sole target is the Linux x86-64 ELF `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are original ELF virtual addresses. Each extent is a complete FDE range.
The scope is the 4,504 first-party Action Wire registrations at
`7f21f18d2f99514a8d8d5c84635931ecb883bada`. This includes the previously unmatched
trailing-stop candidate. Dependency-tagged bodies are excluded. No new registrations or
progress gates are requested. The two dispatchers in [extra.tsv](extra.tsv) stay outside
every main count, including the count of jump tables.

## What the node does when a call unwinds

The 4,504 functions span 4,329,987 code bytes and 351,452 FDE bytes. Two shared CIEs
account for 56 bytes. The 3,044 `zR` functions refer to `0xca6ed8`. The 1,460 `zPLR`
functions refer to `0x103d604` and have 1,460 distinct LSDAs in `.gcc_except_table`.
The tables use 101,055 bytes plus 3,113 bytes to four-byte boundaries. The 15,646
nonoverlapping call-site rows split as follows.

| Row | Count | Static check |
|---|---:|---|
| No landing pad | 5,074 | Zero action |
| Cleanup | 8,162 | Nonzero landing offset, action zero |
| Filter | 2,410 | Action 1 selects the negative filter -1 with no type entries |

The 15,762 calls covered by nonzero landing pads all have the expected frame depth at
their exceptional destination. For each such edge the call-site CFA offset less
`DW_CFA_GNU_args_size` equals the landing-pad CFA offset. Each row boundary and landing
point aligns with an instruction or the allowed end of the function. The CFI check also
decodes the x86-64 stack changes, checks the CFA at 916,937 fallthrough edges, 146,450
local direct branches and 11,901 returns, and confirms that each of 14,836 saved-register
rules has a preceding push at the stated depth. This last check is local evidence for the
save location. It does not prove register liveness on every incoming path.

Tracing the ordinary successors of all 6,369 distinct cleanup entries reaches 42,859
instructions and 1,863 calls to `_Unwind_Resume`. Every visited instruction can reach one
of those calls. They go through the PLT stub `0x63f0a50`, whose jump and relocation
index select `R_X86_64_JUMP_SLOT` at `0x64ee178`. The traversal takes both arms of
conditional branches, treats other calls as returning, and checks nested exceptional
edges through their own LSDA rows. This proves graph reachability. It does not establish
loop termination, the effects of a destructor, or that any particular exception occurs.

The filtered rows share 2,076 distinct landing calls through `0x64df4c0`. The node's
dynamic relocation resolves that slot to `core::panicking::panic_in_cleanup` at
`0x1680cab`. On each freshly matched body the object must name the two kinds of exit
with the corresponding `PLT32` and `GOTPCREL` relocations and addend -4. The indirect
personality pointer in the CIE uses slot `0x64efa28`, which resolves to
`rust_eh_personality` at `0x5cad7b0`.

[runtime.json](runtime.json) gives a separate dependency check using shipped x86-64
`std` and `core` objects from the Rust 1.95.0 sysroot. The 1,439-byte personality, its
physical CIE/FDE/LSDA, its 13 code fields, 37 switch words, constants, and two 48-byte
trait-object vtables agree. Their six method slots resolve to four 12-byte thunks for
`_Unwind_GetTextRelBase` and `_Unwind_GetDataRelBase`. The comparison also covers
`panic_in_cleanup`, `panic_cannot_unwind`, `panic_nounwind_nobacktrace` and their
direct references. It stops at named imports and the downstream panic helpers.
These library objects carry no reconstructed first-party credit.

## Results and limitations

The 32 build configurations supplied exact physical records for **3,741 of 4,504**
registered bodies. This includes 429 of 513 registrations from the main serializer
packet, 497 of 497 from the main deserializer packet and 428 of 484 from the first
relocation wave. All 34 registered dispatchers with a direct 92-word Action table
qualify. All 3,128 compiled table relocations preserve the node's instruction offsets.

| Quantity | Equal physical records | Whole scope |
|---|---:|---:|
| Body extent, bytes | 3,411,735 | 4,329,987 |
| FDE bytes | 280,644 | 351,452 |
| LSDA count | 1,217 | 1,460 |
| LSDA bytes before alignment | 79,294 | 101,055 |
| LSDA bytes through alignment | 81,800 | 104,168 |
| Call-site rows | 12,273 | 15,646 |
| Protected calls | 12,499 | 15,762 |
| Distinct cleanup entries | 4,997 | 6,369 |
| Resume calls | 1,487 | 1,863 |
| Distinct abort calls | 1,604 | 2,076 |

In the new objects, 3,126,463 of 3,411,735 code bytes agree raw. All 3,111,243 bytes
outside the 75,123 four-byte fields agree. None of the chosen witnesses has fewer than
eight fixed bytes. The selected bodies split into 2,080 `source`, 1,422 `prior` and
239 `other` hashes. Of the 34 table-bearing dispatchers, 31 have a `source` hash and
three are `other`. The 1,303 unique witness records include the two extras.

Two of those 34 dispatchers have an LSDA. The `Action` readers at `0x2bd34f0` and
`0x36bf4f0` have 76-byte FDEs at `0x11880a8` and `0x11efddc`, and 85-byte LSDAs
at `0x26b078` and `0x2baf68`. Each protects ten calls across thirteen rows, six of
which route to cleanup and one to a filter. The filtered ranges begin at body offsets
11,045 and 10,991. Both span 67 bytes and route to `panic_in_cleanup` at offsets
11,120 and 11,066. The two resume calls and the filtered call per function have the
matching Rust object symbols. The remaining 32 dispatchers have `zR` FDEs without
a personality or LSDA. A `zR` record alone does not imply that called code cannot
unwind.

The independent `dispatch` and `cancel` repeat builds reproduced all 27 and two
respective matching pairs, including the enclosing object hashes. The two jobs
overlap. The remaining jobs have one compilation here, with replays of their object
files. The existing `full/` decoder lock would not resolve with `--locked`, so the
`maps` run used that Rust driver directly with the existing `d-16` libraries. This
did not reproduce the two 97-row `UserOutcomeAction` readers at `0x3b49960` and
`0x579ea40`. The 96-row JSON reader at `0x3b4d880` qualifies through `outcome`,
and `partitions` reproduces the 41-row Action destructor at `0x4df4e50`. The latter
uses the documented [drop layout stand-ins](../RE-005-node115-action-drop-partitions/README.md).

The former bulk study lacked 422 of the now matching addresses and had a padding
difference at two more. There are **763 addresses without a fresh pair here**, of
which 75 were equal and one was padding-only in that study. Earlier evidence remains
separate. All 531 in-scope contrary records here differ by four trailing CFA NOPs
and their length word. For example, `contains-16` emits an 84-byte FDE at the code
matching `0x2f06ff0` where the node has 88. `errors-16` supplies the 88-byte form.
At `0x53a3ca0`, `limits-16` emits 112 bytes and `limits-16-v0` supplies the target's
108. The original `dispatch` and reordered `cancel` objects alternate which of
`is_cancel` and `seconds` receives those extra bytes. The latter mismatch is recorded
under extras. No padding was removed to claim equality.

Across all historical registrations, 1,005 archived code bodies agree raw and
4,005,074 bytes agree before field exclusion. After excluding the 89,616 archived
fields, 4,503 bodies agree. The archived same-length `0x46d4190` candidate has
1,133 differing bytes out of 2,667, no recorded relocation fields and no new
qualifying object. It stays unresolved in this sample.

The extras are `seconds` at `0x36c3030` and the payload dispatcher at `0x36c3180`.
Their `zR` FDEs at `0xe024b4` and `0xe02500` are 56 and 72 bytes, respectively.
Both match under CIE `0xca6ed8` and neither has an LSDA. Only their unwind evidence
is counted separately here. Their code and jump-table attribution stays with the
original packets.

The tests flip every byte individually in both representative CIE/FDE forms and in
one aligned LSDA. Additional controls alter a landing offset, the CFA, an exit target,
relocation fields and symbols. See [results.json](results.json) for the full metrics.
No whole binary, global linker layout, runtime behavior, source provenance beyond
the recorded evidence, or component equivalence is claimed. The next concrete
question is which codegen partition recovers the two remaining 97-row readers
without changing their established field model.

## Compilation and attribution

[build.py](build.py) reuses the independently authored Rust in this repository. It selects
the [serializer](../RE-010-alt-action-serializers/README.md) and
[deserializer](../RE-010-alt-action-deserializers/README.md) harnesses, their related
serializer and reader layouts, and the smaller Rust drivers named by the script.
`builds.txt` is the ordered search list. Suffixes on Cargo jobs specify codegen units,
features and any subset of binaries. `typed` only compiles the existing type and digest
drivers. No transaction, signature or network operation is performed. The delay
[dispatch.rs](../RE-010-node115-action-delay-seconds/dispatch.rs) control places the
unchanged `is_cancel` method in its own module to change emission order. The
`family-rmp` recipe builds native build scripts with a real linker, then suppresses only
the final probe link. The first cross-build recipe suppressed the build-script link too.
Restoring that link exposed unresolved `_rjem_*` symbols at the final link. Neither
attempt is the source of the credited family objects.

The qualification rule uses one whole x86-64 `STT_FUNC` of the FDE length. Only
four-byte `R_X86_64_PC32`, `PLT32` and `GOTPCREL` fields present in that object's RELA
table may differ. Each offset must correspond to an instruction operand, and every
unplaced field must contain zero. All other code bytes must agree. No relaxation or
manual mask is used. For the earlier archived candidates, the historical field list is
checked separately and each field is excluded on both sides.

For each qualified ET_REL body, the FDE's initial-location relocation must resolve to
that exact section and offset. Where present its LSDA relocation must resolve into
`.gcc_except_table`. The CIE references `DW.ref.rust_eh_personality`, whose zero
initializer has a 64-bit relocation to `rust_eh_personality`. The comparison places the
CIE's indirect personality reference, the FDE's CIE back-distance, initial location and
LSDA pointer at their known node coordinates. It compares every resulting byte,
including the record lengths, CFA programs, trailing NOPs, exception rows, actions,
filter lists and LSDA padding. It also checks the raw `.eh_frame_hdr` pair at the
start's index in the full ELF FDE ordering. This is a test under the observed linker
layout. It does not predict that layout.

[records.tsv](records.tsv) carries the FDE, CIE and LSDA locations, outcome, raw and
fixed code counts and compilation job per address. The `bulk` column compares against
the earlier [unwind study](../RE-002-node115-unwind-comparison/README.md) at this
base. A dash means absent from that particular study. [scope.tsv](scope.tsv) pins the
historical ID, bounds, source bytes by path, offset and digest, prior digest when
present, and target-body hash. [fields.bin](fields.bin) is zlib-compressed JSON of
historical field offsets and relocation kinds keyed by hex start. [objects.bin](objects.bin)
uses the same encoding for a start-to-witness index, shared unplaced code, object hashes,
symbol names, field offsets, unwind records, exit symbols and dispatch offsets. Each
witness key is the SHA-256 of its uncompressed canonical JSON. `differences` retains
the first contrary record per job, address and outcome, even if another object qualifies.
Replays of the frozen evidence require no access to a changing window registry.

Candidate selection prefers exact physical records, then records differing only in
padding, then other outcomes. Within each class a `source` hash matches the archived
candidate, `prior` matches its archived predecessor, and `other` qualifies on the
fresh object's full fixed code and unwind data alone. The last category provides
evidence of code shape and exception behavior. Neither byte identity nor a symbol
name proves which concrete generic was in the stripped binary. Multiple copies can
share one witness. Calls, vtables, types and constants outside the checked exceptional
paths and dispatch tables remain separate obligations.

## Reproduction

From the repository root on Linux x86-64, use the pinned node, Rust 1.95.0 with the
GNU Linux target, Python 3 with `iced-x86`, GNU binutils, GNU build tools, the vendored
crates, and a populated offline Cargo cache. The static replay uses the existing
`tools/unwind_compare_115.py` ELF/DWARF reader. [offline.log](offline.log) records the
versions and actual offline checks. The captured node and the generated programs
were never executed. Cargo runs its ordinary build scripts. Use a fresh directory
under `work`. The fixed-path upstream Cargo harnesses use an exclusive file lock and
create temporary links only when the requested paths are free.

```sh
p=research/work-items/RE-005-i3912-unwind-action-bodies
export PYTHONDONTWRITEBYTECODE=1
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -O "$p/compare.py"
python3 "$p/runtime.py" >work/action-wire-runtime.json
cmp "$p/runtime.json" work/action-wire-runtime.json
python3 -m unittest discover -s tests -p 'test_action_wire_unwind_bodies_115.py' -v
```

To recompile and verify the object records, including relocation referents, run

```sh
out=work/action-wire-objects
python3 "$p/build.py" "$out"
python3 "$p/compare.py" --objects "$out"
python3 "$p/build.py" "$out/repeat" dispatch cancel
python3 "$p/repeat.py" "$out" "$out/repeat"
```

The full search compares the chosen code, fields, normalized object back-reference,
physical records, switch targets and unwind exits with the saved evidence. Object
paths, symbol suffixes and whole-object hashes can depend on the checkout. To save
an independent result, pass `--output work/new-action-wire-results` to `compare.py`.
For an optional audit of scope selection, run
`python3 "$p/baseline.py" /path/to/clean/base-checkout` against the specified original
commit. That command also rediscovers direct RIP-relative table candidates in the
registered bodies and excludes longer table prefixes. The 92-word offsets in each
credited table must still be supplied by the compiled ELF relocations.

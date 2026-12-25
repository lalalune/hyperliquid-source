# RE-009 · #3910 · Can a constructor-free Rust build label both archive openers?

Linux x86-64 node #115, ELF virtual addresses, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. Neither the captured node nor a linked fixture was executed.

**Conditional result.** An independently compiled application with the entire
archive constructor omitted gives the assignments below. Placing all thirteen
fields in the corresponding Rust constructor object yields 326/326 equal bytes
at `0x5b57a00`, SHA-256
`d656eae6b27d44023d820cb4534feca0093d3a88ca8c933ea352f5bbdc8dfbc6`.
The assignments depend on a particular Rust symbol order. Changing the
Cargo source root breaks that order. The disjoint target graph alone still
admits both assignments. These are additional grounds for an existing
comparison. This packet adds no registry entry, address span or completion credit.

| Constructor PLT32 field | Selector | Typed role | Predicted destination |
| --- | ---: | --- | --- |
| +0x27 | 21 | EvmTxs | 0x57c58d0 |
| +0x3c | 22 | EvmBlockNumbers | 0x57c6110 |

## What fixes the order in the model

The [earlier experiment](../RE-009-i3910-constructor-order/) collected all six
router symbols together, or linked each family in isolation. No combined
build had both the archive spacing and the three independently labelled EVM
positions. The [shard placement](../RE-009-i3910-shard-placement/) identified
different formatter, prefix and source-location groups for state and archive.
This suggested trying two compiler owners within the same program.

[Generation](generate.py) starts with the independent typed projection and
the repository's two-field EvmTxLookup declaration. It retains the recovered
`db/src/db_hub.rs` line 51 column 18 for the indexed access. A client owns
each family, using ordinary Rust statics of three function pointers per role.
Two actual library crates gave 328-byte constructors with indirect calls.
Using one codegen unit per library also coalesced the equal-width archive
openers. Putting the clients in the application with a shared router module
restored the direct calls but interleaved both families. Private router
modules in the two application clients restored two separate codegen units
and the 326-byte constructor. The initial release wrappers were 139 bytes.
Retaining the Writer destructor in each client, following the
[loaded-table control](../RE-009-i3910-route-copy/), restored six 153-byte
wrappers. Their link spacing does not place the release pair. That placement
still relies on the earlier within-binary writer inference.

[Controls](perturb.py) remove both the constructor implementation and GROUP
static before rustc runs. The six opener labels come independently from the
typed root relocations in ET_REL and RELATIVE addends in the linked ELF.
[Capture](collect.py) checks the definition order before optimization, after
ThinLTO import and after its pass manager, the resulting object sections
and linked addresses. Each router has 1,056 bytes, 37 relocations, an 84-byte
FDE and 68-byte LSDA. The [record](links.json) interns raw symbols and
compiler shapes. Section tuples store the shape index, FDE distance to CIE,
then symbol indices in field order. All three projections have the same
opener order. One includes local Writer references and a second repeats
that build with clean outputs. They share dependency identities.

For the constructor-free build with the Writer references, the two translations
use only BLOCKS and ACCOUNTS. The table is arranged by source role, without
using the constructor destinations for sorting.

| Label | Rust application | Relative to its anchor | Projected #115 | Surviving #115 call |
| --- | ---: | ---: | ---: | ---: |
| TXS | 0x49510 | −1056 | 0x57c58d0 | none recovered |
| NUMBERS | 0x49d50 | +1056 | 0x57c6110 | none recovered |
| BLOCKS | 0x49930 | 0 | 0x57c5cf0 | 0x51d04e1 |
| ACCOUNTS | 0x4a600 | 0 | 0x3d4cbe0 | 0x38c284a |
| CONTRACTS | 0x4a1e0 | −1056 | 0x3d4c7c0 | 0x38c287c |
| STORAGE | 0x4aa20 | +1056 | 0x3d4d000 | 0x38c28ae |

[Projection](layout.py) requires both translated state positions and exactly
the unordered pair of remaining archive candidates. It applies a separate
translation per family to each exception section. [Checks](evidence.py)
recover all six corresponding FDE and LSDA addresses with no permutation.
These records follow the same physical order as text. The relative order
and distance **between** the families are unconstrained and differ from #115.

## Target-side test

[Replay](verify.py) masks the full constructor and both exception records with
zeroes and again with 0xcc. The reader also rejects overlapping requests.
The FDE search index and neighboring physical frames place the 68-byte FDE
at `0x13be6c4` and 48-byte LSDA at `0x3f7118`. The two projections agree.

All six routers select the same memcpy, Writer daily, Writer hourly, unwind
resume and panic operands. The GOT, PLT and dynamic relocations check those
fields. An independent owner references the other copy of the receipt literal.
The earlier writer classification across eight other groups supplies +0x118
and +0x127. The shorter tree selects the blocks release twice. Every operand
starts at zero, then receives S + A − P with A = −4. No linked target or
candidate bytes supply a field. The previous 9-field and 11-field outputs
are checked after the full projection is fixed.

| Comparison | Equal bytes |
| --- | ---: |
| Rust object | 280/326 |
| Nine fields from [point placement](../RE-009-i3910-point-placement/) | 310/326 |
| Eleven including the earlier empirical releases | 318/326 |
| All thirteen including these empirical openers | 326/326 |
| FDE and LSDA | 68/68 and 48/48 |

[Comparison](comparison.json) records translations, controls and hashes.
[Code](placed.hex) starts at decoded offset zero. [Exception data](unwind.hex)
starts with the FDE, then the LSDA at decoded offset 68. Every low bit flip
in the 442 bytes, every one-byte shift of each field base, shifted anchors,
ties, a changed disjoint selector, a changed GOT field, reversed IR order
and swapped compiler symbols fail. Exchanging the two openings in the
completed constructor changes just four bytes, at 39, 40, 60 and 61.
The gain of eight counts all previously zero field bytes.

The separate [reference survey](audit.py) checks unaligned file-backed
absolute pointers, 61,001 dynamic relocations, 510 dynamic symbols and
potential PC32 fields into the full six router intervals. It decodes 402
candidate FDEs and tests all starts covering seven candidate or adjacent
bytes outside those FDEs. It also checks signed dword switch tables from
43,582 possible RIP-relative LEA bases in read-only data. Runs continue
until an entry falls outside text. The overlapping runs deliberately
overcount possible entries. [Both fills](audit.log) recover only the four
labelled calls above. This does not exhaust computed addresses, compressed
tables, runtime state or all possible transfers outside indexed code.

## Limits and reproducibility

The [original constraints](MODEL.md) and [follow-up](FOLLOWUP.md) separate
the first model from the application-module refinement. This is retrospective.
The addresses had already been published. A preliminary projection masked
the 326 code bytes. The full replay also masks the FDE and LSDA. Seven of
20 links with all six labels pass the two spacing tests. All seven agree and
share symbol identities. A 21st control omits both archive hash statics.
Its two compiler calls still use the previously labelled symbols. The
[builds](capture.log) retain the unsuccessful shared, private-library, v0,
single-unit and relocated variants. No object was edited, and no symbol,
section or linker script was sorted to fit.

Moving the Cargo manifests changed the emitted crate identifiers. The new
archive order was BLOCKS, TXS, NUMBERS, and state became CONTRACTS, STORAGE,
ACCOUNTS. Both violate known anchors. Changing only output and client-source
paths with the original dependency manifests preserved the ordering.
A simultaneous swap of both anonymous opener labels preserves every
unlabelled offset in all three sections. The compiler's static roots reject
that swap for this model. The private source names, original crate IDs,
codegen partition and production linker order remain unknown. Agreement
with the comparison target cannot resolve those unknowns.

From the repository root use Python 3.12, pyelftools 0.33 and Capstone 5.0.7.
The optional wider survey used NumPy 2.4.4. The build also needs x86-64
Linux Rust 1.95.0, llvm-tools, a C toolchain and cached dependencies.

```sh
p=research/work-items/RE-009-i3910-constructor-proof
mkdir -p work
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/inputs.sha256"
python3 -B "$p/verify.py" > work/constructor-proof.log
cmp "$p/offline.log" work/constructor-proof.log
python3 -B "$p/audit.py" > work/constructor-proof-audit.log
cmp "$p/audit.log" work/constructor-proof-audit.log
bash "$p/rebuild.sh" "$(mktemp -d)/build" portable
```

[Offline results](offline.log), [original build excerpts](experiments.log)
and the [fresh build](rebuild.log) retain the checks. The first two scratch
transfers missed a path module and a vendored README. Restoring the checkout
inputs resolved both. Logs replace the scratch path with `$WORK`. The rebuild
uses the same copied manifests and pinned scratch lock as the earlier probe.
[Sources](sources.sha256) cover all generated variants.

`portable` reproduces a fixed experiment after inference. It first builds
the actual locked dependencies with Cargo. [Three library invocations](cargo-rustc.json)
were extracted from the clean Cargo verbose log. [Replay](commands.py)
rebases only source, output and dependency paths, preserving the recorded
Cargo metadata and artifact suffixes. [Validation](portable.py) checks
exact opener symbols, per-family text/FDE/LSDA spacing and object shapes.
In the staged fresh build all six absolute opener addresses moved by 32 bytes.
This test contributes no additional vote to the prediction.

For the original 21 ordinary Cargo and rustc controls plus that replay, use
`all` in place of `portable` with a fresh directory. This bundles the commands
used in the separate experiments. Its new `links.json` preserves local crate
identities and can differ by path. Structural checks do not require identical
placement. The all-in-one invocation tested here was `portable`.

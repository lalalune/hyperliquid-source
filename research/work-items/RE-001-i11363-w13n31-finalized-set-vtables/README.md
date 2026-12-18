# RE-001 / #11363 / #3929: finalized-validator-set visitor vtables

Component: bridge formatting visitors. Target: Linux x86-64 hl-node **#115**,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision and tools are in `inputs.json`. New independently authored code is
MIT. Only this new packet changes; no registry, shared source, imported evidence,
progress gate or existing packet changes. No numerical coverage credit requested.

## Bounded question and overlap

Recover the complete `.data.rel.ro` vtable family whose formatting method emits
`struct VoteEthFinalizedValidatorSetUpdateAction`. The existing three formatter
body comparisons do **not** compare their vtables. `prior-records.json` retains
only those precise registry records and replay checks their body digests against
the target. It is provenance, not an imported implementation or mutable-registry
build dependency. No existing registered source was modified.

The coordinator snapshot was clean; branch `codex/next-13-31` was created from
`refs/remotes/coordinator/w13`. No fetch or pull was performed. Before creation,
address searches across packet Markdown, Python and JSON returned no references
to these three table addresses. The seed catalogue has no inferred address
seeds. The previous deposit-prune packet is absent from this snapshot and was
intentionally not restored. This work excludes #11389 reader comparisons,
reserved addresses, signing and cryptographic operations.

## Observations

All addresses below are original ELF VAs. `observations.json` includes file
offsets, original table/body/literal hex, real FDE bounds and offsets within
`.eh_frame`, decoded instructions, exact dynamic relocation tuples, and source
object bindings. A full `.text` scan of this complete instruction form and all four literal
occurrences finds exactly the three listed methods, each with a real FDE. The
family has exactly three `.rela.dyn` method references:

| Vtable VA | Method VA | Method end (exclusive) |
| --- | --- | --- |
| `0x6427fc8` | `0x29b06f0` | `0x29b0709` |
| `0x6470278` | `0x4468000` | `0x4468019` |
| `0x64ac810` | `0x5942750` | `0x5942769` |

Each complete table is **32 bytes**, aligned to eight bytes. Its four stored
words are `(0, 0, 1, 0)`: null drop slot, zero-sized visitor, alignment one,
and an initially zero method slot. Exactly one symbol-zero
`R_X86_64_RELATIVE` occurs at table+24, with addend equal to the listed method.
No other relocations overlap the table. The compiler independently emits the
same full 32-byte section with `R_X86_64_64` at +24. These are complete compiler
objects/sections and target use-backed extents, not target symbol-table claims.

All methods load the Formatter output object and its method at offset 24,
load the selected 47-byte literal at `0x7d21de`, pass length 47, and tail-dispatch.
Real target FDEs establish each complete 25-byte extent. The compiler emits the
same instructions with one `R_X86_64_PC32` relocation at +14, addend -4. Replay
enumerates all four occurrences of those bytes in `.rodata` and checks the
decoded operand against the observed binding. The other three occurrences are
prefixes of longer `with 1 element` diagnostics; substituting any of their
addresses must fail complete method equality. Content alone cannot choose the
correct address.

Five direct RIP-relative LEAs reference the tables: `0x204e97d`, `0x210b86c`,
`0x39c917c`, `0x3a5205d`, and `0x56c55bc`. Replay decodes from each containing
FDE start to confirm instruction boundaries. These are use-site observations,
not new comparisons or reconstruction claims for the containing readers.
The search is complete for this encoded LEA form, not all possible indirect
references. The instruction-form census does not prove absence of semantically equivalent
formatters with different code shapes. The method-reference census covers
`.rela.dyn`, not all pointers
that could be constructed dynamically.

## Independent reconstruction and comparison

`probe.rs` is a minimal zero-sized Rust visitor with one formatting method,
exposed through a real Rust trait object. It uses the official installed Rust
1.95.0 standard library and no Cargo dependencies. The trait is an **ABI
witness**, not a claim to reconstruct the full Serde Visitor trait, original
crate graph or private source. Type ownership is supported by the diagnostic,
existing focused code records, and the actual table-to-method-to-literal chain;
outer request ownership and parsing remain outside scope.

Replay builds with `--crate-type staticlib -C opt-level=3 -C panic=abort
-C lto=thin -C codegen-units=1 -C save-temps`, and a source-path remap. It selects
the table via the compiler-emitted `EXPECTATION` fat pointer, follows the table's
compiler relocation to the complete method symbol, and follows that method's
relocation to the whole literal section. Two fresh directories must produce the
same selected object hash, complete bytes and relocation shapes.

The raw vtable bytes match; all loaded pointer values match after applying the
actual source and target relocation types. Complete method bytes match after
placing the single compiler PC32 relocation. There are **no normalization masks**
or inserted target bytes. This is explicit binding to observed target VAs, not
an independently linked whole-ELF placement claim. The selected literal is one
shared span, not three separately recovered literals. Existing formatter
code earns no new coverage credit.

The initial non-LTO build produced a 21-byte method calling Formatter::write_str;
`preliminary.json` retains its bytes and extent mismatch. ThinLTO inlines that
standard-library path and closes the difference. The first extraction attempt
also rejected a section-symbol relocation where it expected STT_FUNC directly;
replay now resolves that same section/value to its unique sized function symbol.
Neither failed attempt counted as validation. A later uniqueness assertion
failed because three longer diagnostics share the same prefix; the original
failure is retained in `failed-unique-literal.log`. The corrected check requires
the full four-address census and rejects each alternative binding.

## Replay and validation

From repository root, no arguments required:

```sh
python3 -B research/work-items/RE-001-i11363-w13n31-finalized-set-vtables/replay.py
(cd research/work-items/RE-001-i11363-w13n31-finalized-set-vtables && sha256sum -c MANIFEST.sha256)
```

Requires Python with pyelftools/Capstone, and installed Rust 1.95.0. No downloads.
Scratch builds stay under this packet's ignored `.scratch/`. `--record` is an
explicit authoring option; ordinary replay compares all observations exactly.
`inputs.json` records versions; `MANIFEST.sha256` pins all durable packet files.
The full artifact digest is authenticated before static inspection.

Positive control: authentic target and fresh compiler objects. Negative controls
reject **363** cases after digest verification: every compared table, method and
literal byte flipped individually; truncated/extended extents; changed dynamic
relocation offset/type/symbol/addend; extra relocation; shifted FDE boundaries;
and wrong literal binding. Both Rust tests pass, covering visitor size/alignment,
exact diagnostic, sink capacities 0/1/46/47/48/128 and propagated write errors.
Only the authored test executable runs; no captured instructions are executed
or emulated. Source tests alone are not target equivalence evidence.

`replay-root.log` and `replay-isolated.log` record successful runs at two different
absolute paths. The isolated tree contains only this packet and the authenticated
target input; it has no shared source, prior packet or historical Git dependency.
`reproduce.log` records `make -j2 reproduce`. `verification.log` records
`make doctor verify`. The coordinator owns the full test shards; they were not
rerun. Final packet hashes and `git diff --check` are checked before commit. The first
final `make verify` attempt rejected a stale manifest inside an ignored isolated
scratch copy (the verifier scans ignored paths too). Only those newly created
scratch-copy manifests were regenerated; the rerun result and original failure
are both retained in `verification.log`. No existing evidence was altered.

## Limits and next question

The complete selected vtable family and formatter bindings are reproduced.
The formatter's indirect output method, original Serde integration, whole caller
bodies, original unwind behavior, linked layout, other bridge visitor families,
and whole-node equivalence remain open. Panic=abort is a probe build choice,
not recovered target-wide panic configuration. There is no node execution,
network activity, source-graph completion or acceptance-gate claim. Next useful
work is a separately assigned closure of the output/diagnostic helper binding;
#11389 reader work is explicitly excluded from this packet.

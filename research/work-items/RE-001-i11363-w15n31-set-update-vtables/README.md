# RE-001 / #11363 / #3929: set-update formatting visitor tables

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component: bridge-related set-update diagnostic visitor (the existing catalogue
allocates its formatter code to consensus). This is formatting only: no signing,
cryptography, reader reconstruction, or target execution. Independent code is MIT.
Base HEAD: `fc1f9e02f7e3ddd0f7fc2c2dedf533d5dcec0d2e` on
`codex/repair-w14n31`. The supplied checkout was dirty with preserved untracked
w13 work, so no branch switch or synchronization was performed. No existing
file was edited. No shared registry, component gate or numerical credit changes.

## Bounded question and novelty

Recover the complete non-text vtable family whose formatting method writes
`struct SignValidatorSetUpdateAction`. The earlier w11n31 bridge packet's 18
labels do not include this label. Hex-address searches initially returned no
matches, but decimal-address searches found prior leads in
RE-002-node115-serde-expected-tables-link/candidate-tables.json and
RE-008-alt-chain-diagnostics/records.json, plus reader reference placements.
The expected-tables packet explicitly says it does not reconstruct table data.
The new gap closed here is complete freshly built table comparison, relocation
binding and corruption controls; table discovery itself is **not new**.
`prior-table-leads.json` preserves the exact three existing lead records.
The three formatter bodies are **already registered** in fp-consensus.json;
this packet does not claim new function recovery. `focused-records.json` pins
only their exact IDs, bounds, labels, digest and boundary records. No mutable
whole registry, historical Git object, shared crate or prior generated binary
is a replay dependency. All implementation files here are new and independent.
The prior finalized-set packet and excluded bridge reader #11389 are untouched.

## Observations

All coordinates are ELF virtual addresses; file offsets and complete bytes are
in observations.json. The exhaustive dynamic relocation scan finds:

| Table VA | Method VA | Table bytes | Concrete size | Concrete alignment |
| --- | --- | --- | --- | --- |
| 0x6427b08 | 0x29b06b0 | 32 | 0 | 1 |
| 0x646fc58 | 0x4464ab0 | 32 | 0 | 1 |
| 0x64ac850 | 0x5942170 | 32 | 0 | 1 |

Each table is 8-byte aligned in `.data.rel.ro`. All four on-disk words are
`0, 0, 1, 0`. Each table has exactly one dynamic relocation: offset +24,
R_X86_64_RELATIVE, symbol index zero, addend its respective method address.
The zero-sized visitor requires no drop entry. Table extent follows from the
fresh single-method trait vtable and exact relocation set, not neighboring
function starts. An exhaustive code-shape scan, checked against real FDE extents
and exact literal contents, finds exactly these three formatter copies. This
is a complete family under that literal-only formatter definition; it is not
all bridge visitors or all possible implementations of this diagnostic.
Instruction-boundary LEA xrefs are decoded from containing FDE starts and
recorded. This proves references, not caller behavior.

## Independent build and comparisons

`visitor.rs` defines a zero-sized `SetUpdate` and a single-method `Expected`
trait using standard `fmt::Formatter::write_str`. These names are independently
chosen; original private Rust names and trait identity remain inference.
No assembly, byte transplantation, external crate or invented Cargo graph is
used. Two fresh rustc 1.95.0 ThinLTO executable builds must be byte identical.
Build flags and compiler version are recorded in observations.json. The
resulting executable is read statically and never executed. Only a separate
fresh Rust test executable is run.

The compiler emits a complete 25-byte formatter with a matching FDE, and a
complete 32-byte vtable with exactly one relative relocation to that symbol.
Every instruction byte matches the target except the four-byte RIP-relative
literal displacement at method +14. Both displacements must resolve to the
same exact 35-byte label. No other instruction bytes are masked.

The freshly linked table and captured target both have zero in the method
slot on disk and carry the address in the dynamic relocation. All 32 on-disk
bytes are raw-equal. The replay verifies both encodings, resolves both actual
relocations, binds the fresh method to each target copy through the complete
formatter comparison, and compares every resolved table word. No metadata
bytes are ignored. Relocation addends and placement differ: this is not a
raw-equal target-positioned linked ELF. The build's linker output is not
claimed to reproduce the whole captured ELF.

## Replay and controls

From repository root:

```sh
python3 research/work-items/RE-001-i11363-w15n31-set-update-vtables/replay.py
python3 research/work-items/RE-001-i11363-w15n31-set-update-vtables/check_isolated.py
(cd research/work-items/RE-001-i11363-w15n31-set-update-vtables && sha256sum -c MANIFEST.sha256)
```

Requires installed Python 3, pyelftools, capstone, rustc 1.95.0 and binutils;
uses no network or downloaded sources. Target digest is authenticated before
parsing. Builds use temporary packet-local directories, cleaned automatically.
The replay verifies stored observations exactly on subsequent runs, including
fresh ELF hashes, so absolute-path drift is detected independently of crate
hashes. Isolated replay copies only this packet and the authenticated artifact
under a second repository-shaped path; see isolated-replay.log.

Controls mutate every byte of each complete table, reject truncated and
oversized tables, missing/duplicate/wrong-slot/wrong-kind/wrong-symbol
relocations, shifted methods and substituted same-label copies. Separate
in-memory ELF controls corrupt each formatter byte and the referenced literal,
and reject incorrect full method extents. Rust tests exercise sink capacities
0, 1, one below, exact, one above, and usize::MAX; check one write call, error
propagation, unchanged output on failure, and ignored width/precision flags.
These are tests against the statically established contract, not execution
of the captured implementation.

## Validation and limits

Exact outcomes are retained in replay.log, isolated-replay.log,
prerequisites.log and reproduce.log. `make doctor verify` and
`make -j2 reproduce` were run; no unsharded full test suite was run per assignment.
Doctor reports analysis ready but exact node rebuild evidence incomplete.
Full-node, helper, reader, caller, ABI-wide and behavior equivalence remain
unproven. No progress gate is requested. The next bounded question is original
linker placement and RELRO relocation encoding closure for this family.

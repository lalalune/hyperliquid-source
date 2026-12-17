# RE-001 / #11363 / #3929: compiled STATIC_CONFIG storage object

Component: constants. Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
New MIT-authored comparison packet; reused Rust source is the repository's MIT
reconstruction, not decompiler output. Base commit:
`5685ac5c0fa0be109b62ae1159f35d8c4f07dfae`. Fetched and inspected main:
`5978c354e7b99cf9945660656bae326472edcff3`; all three input source trees
are identical to that main revision. No prior commits or packets changed.

## Question and prior evidence

Does rustc emit the target's previously audited but not build-compared
`STATIC_CONFIG` storage from the existing independent Rust source?
The constants scope census lists this object as open. The later
`RE-015-i3909-data-init-unwind-closure/audit.py` compares it with a handwritten
zero/state pattern, not a compiled Rust object. The constants CGU and table
identity packets compare other regions. Searches of fetched-main packet READMEs
found no compiled comparison of this 88-byte object. The source catalogue and
prior census provide leads; the replay checks the current target directly.
This is a storage comparison, not another initializer or consumer implementation.

## Observations and comparison

| Property | Target | Compiled object |
| --- | --- | --- |
| Location | ELF VA `0x64f06c0`, file offset `0x64ed6c0`, `.data` | named `STATIC_CONFIG` ELF object symbol, `.data.*` |
| Extent | `[0x64f06c0,0x64f0718)` candidate storage extent | symbol size 88, alignment 8 |
| File bytes | 80 zero bytes, `03 00 00 00`, four zero bytes | identical, 88/88 raw equal |
| Relocation | offset 0, `R_X86_64_RELATIVE`, symbol 0, addend `0x17785f0` | offset 0, `R_X86_64_64`, local FnOnce call_once section, addend 0 |

The byte partition is **80 non-relocation equal bytes + 8 relocation-field raw
equal bytes**. There are zero byte mismatches and no masks. There is **one
unresolved initializer target**: equal zero placeholder bytes do not establish
loaded-pointer equality. The ET_REL absolute relocation versus the target's
PIE dynamic-relative relocation is an expected link-stage distinction, not a
qualified mapping of their function bodies. Every relocation overlapping the
88-byte target interval is checked, including possible starts up to seven bytes
before it. The object has exactly one relocation in its dedicated data section.

Focused full decoding of the 89-byte reader at `0x15474d0` confirms its RIP load
from GOT `0x64e0918`, whose RELATIVE addend is the cell; its dword load at `+0x50`
and test, and its byte load at `+0x48`. Raw instructions and both byte sequences
are retained in `raw-evidence.txt`. The 88-byte target extent is inferred from
these layout observations, the earlier audit, and the independently emitted
symbol size; the stripped target supplies no symbol-size proof. The last four
bytes are compiler padding, not additional meaningful configuration fields.

## Build and replay

From repository root, on Linux x86-64 with rustc 1.95.0, Python, pyelftools and
Capstone installed:

```sh
python3 -B research/work-items/RE-001-i11363-w45-static-config-object/replay.py
(cd research/work-items/RE-001-i11363-w45-static-config-object && sha256sum -c MANIFEST.sha256)
git diff --check
```

`replay.py --write` refreshes the two generated evidence files. Default replay
compares them exactly. It builds twice in temporary directories within this
packet, deleting them afterward. Builds are sequential (one rustc process),
with no Cargo resolution, downloads or execution of emitted/captured code.
No Cargo.lock is needed for these direct rustc invocations: the two dependency
rlibs come from the specified repository source paths. All input `.rs` hashes,
exact compiler options, object hash and tool versions are in `measurements.json`.
The three crates are `node115-chain-name-codec`, `node115-spot-mark-codec` and
`global-constants`; the latter uses `opt-level=3`, `overflow-checks=yes`,
`codegen-units=1`, edition 2021 and `--emit=obj`.

The build uses the existing default configuration (no `node-json` feature).
That choice preserves the storage type but uses a different JSON implementation
in initializer code. It is explicitly **not** evidence for initializer code,
its helpers or its call targets matching #115. No source bytes or target data
are transplanted into the reconstruction. The compiler supplies the lazy-cell
representation from the existing `LazyLock<StaticConfig>` declaration.

## Validation and limits

Both complete emitted objects have the same SHA-256. All 95 controls reject:
88 individual file-byte flips, truncation, extension, missing relocation, and
independent relocation offset/type/symbol/addend changes. These are comparator
controls, not target execution. The initial reader assertion incorrectly
expected `cmp` rather than the observed `mov`/`test`; it failed and was corrected
against the exact disassembly. The existing source emits one unused-import
warning, preserved in raw evidence.

`make doctor`, `make verify` and `make -j2 reproduce` are run with verbose logs
under `work/`; concise results and log hashes are retained in `checks.json`.
The coordinator owns the final full-suite/catalogue checks. No registry or gate
changes are requested. This adds a compiled storage comparison, not 88 bytes of
whole-object relocation-qualified identity. It does not close #11363 or #3929,
prove runtime initialization, final placement, neighboring-object boundaries,
or whole-ELF equivalence.

Next question: compare the actual node-json initializer body and link its
relocation to `0x17785f0` in the same build, retaining all helper differences.

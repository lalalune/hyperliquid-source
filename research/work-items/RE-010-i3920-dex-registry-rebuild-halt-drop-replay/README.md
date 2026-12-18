# RE-010 #3920: restore halt cleanup proof on the coordinator snapshot

Component: dex-registry. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference/base: `b659f4b9efc79b7f76fd80ae79360d08b696bdea`.
Prior authored result: `f3d7545ca87022842092c6d1a16b98a1ed5be146`.

## Scope and drift

The assigned coordinator snapshot omits the previous halt-error-drop packet;
its byte-window registry also contains no `0x42320d0` entry. The user's explicit
priority is to handle prior-packet drift first and preserve former raw evidence.
This packet restores that proof in the permitted new directory and strengthens
its replay controls. **This is not a new function recovery or new coverage.**
No production code, prior evidence, shared registries, or gates are changed.

All seven original packet files are preserved byte-for-byte: README, checks,
offline log, replay and manifest carry the `original-` prefix; comparison JSON
and Rust anchor retain their names. The historical README's paths and successful
baseline statements apply to its old commit, not this checkout. Its original
manifest can be checked by mapping those five renamed files back to their names.

## Evidence and independently authored Rust

See `original-README.md` for the full original observations and inferences, and
`comparison.json` for compact original instructions, compiler bytes, FDE/CFI/LSDA,
relocations and caller edges. Coordinates are ELF virtual addresses:

- Validator `0x2913750..0x2914169` calls halt `0x2bee760..0x2beecce`.
- Halt calls cleanup `0x42320d0..0x423241a` (842 bytes) on normal and unwind paths.
- Complete cleanup: 788/842 raw bytes equal; 778/778 non-relocation bytes equal;
  all 16 actual relocation operands resolved and checked, producing 842/842 equality.
- Four complete jump tables: 156, 26, 7 and 36 entries. Direct destructors:
  `0x4232440..0x4232511` (209 bytes), `0x4233f10..0x4233ff2` (226 bytes).

The MIT Rust enum model comes from the existing error-drop packets; the source
anchor `io_anchor.rs` preserves the I/O destructor pointer ABI. The full source
model hashes, compiler object operands, failed value-ABI candidate and target
records remain unchanged. No machine-code transplant or captured execution.
Existing seed/catalogue labels provide leads; actual ELF FDEs establish bounds.

## Replay and additional controls

From repository root:

```
python3 -B research/work-items/RE-010-i3920-dex-registry-rebuild-halt-drop-replay/replay.py
```

Requires Rust 1.95.0, Python 3, Capstone, pyelftools and binutils. The existing
vendored manifests and locked dependencies are used offline with at most two
build jobs, opt-level 3, ThinLTO, 16 codegen units, and overflow checks. Two fresh
source builds must agree; the unanchored ABI and changed-ownership builds must
fail comparison. The retained original comparison JSON must reproduce exactly.

In addition to the original 778 instruction-byte, 225 jump-table, ABI,
ownership, wrong-callee and parent extent controls, replay now rejects:

- 16 invalid relocation kinds and 16 nonzero object relocation operands;
- 12 changed non-data relocation addends;
- every non-relocation byte of both direct destructors (399 mutations);
- both truncated and padded extents of both direct destructors (four cases).

Data relocation addends are not counted among those twelve controls; the
existing reader resolves section addends into complete jump-table comparisons.
These tests strengthen rejection evidence, not the covered denominator.

## Verification and limits

Current results are recorded in `checks.log` and `offline.log`. `make doctor`
passed. `make verify` failed at the existing packet digest mismatch for
`src/clearinghouse/src/margin_tiers.rs`; the earlier signature and import checks
passed. That unrelated file was not changed and the failure was not bypassed.
`make reproduce` passed for node and visor inventories. Full suite and catalogue
integration remain coordinator-owned.

This is a bounded static compiler comparison, not full component identity.
Whole halt semantics, populated-account collection at `0x4473440`, dynamic
vtable closure, allocator internals and platform unwinder remain unresolved.
Next task: recover the populated-account path with appropriate clearinghouse
ownership. No full-scope gate or coverage increase is requested.

## Fresh-root replay of the three Rust symbols

The original `comparison.json` remains pinned byte-for-byte. The
[receipt](symbol-roots.json) lists the exact compiler symbols observed
at each of two fresh source roots. Each run preserved its two equal
builds, both helper bodies, the complete parent, all 16 fields, four
tables, unwind data, caller observations and previous negative cases.

Three Rust disambiguators changed. Their 22 appearances consist of
two helper definitions, one parent and its comparison record, and
nine dependent references in each parent copy. The graph check
requires each helper reference to name exactly the helper compiled
in that build. The four read-only sections must use that build's
exact parent name, with offsets 0, 624, 872 and 728 respectively.
Imports remain literal. Only three 16-hex-digit suffixes may vary at
those verified positions. The remaining object and comparison fields
must agree with the archived JSON, including order and all data bytes.

Archived and live object rows separately undergo target placement,
FDE and unwind checks. Changing one suffix at any of the 22 sites
must break that set of bindings. This check runs on both graphs.
The original ABI, ownership, wrong-callee, length, instruction,
relocation and jump-table controls remain in force. A fresh report
with all current symbol names is saved under
`work/dex-halt-proof-*/comparison.json` on each replay.
The old report is never rewritten.

The 842-byte parent still has 788 raw equal bytes and all 778
unmasked bytes equal. Its 209-byte and 226-byte helpers are checked
by the existing placement rules. The result remains a static
comparison of the same three functions with no added byte credit.

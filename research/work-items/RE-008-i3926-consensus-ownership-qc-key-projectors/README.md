# RE-008 / #3926: QC key-projector sharing and callee-sensitive ownership

- Component: consensus; static admission/membership helper proof, no gate request.
- Target: Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Analysis base: `1adeb7f9141e8f00ffc700769619bc631a1c700f`.
  Replayed after main advanced to `8409173c6cb66551396240d752e8c47772b1df9b`;
  the five intervening commits change no selected packet, parser or target.
- Authored files: this new directory only. No imported code, implementation or
  shared registry changes. No captured instruction execution or emulation.
- Question: which apparent copies beneath the QC signer collector actually
  preserve its helper bindings, and which merely resemble it after masking?

## New proof and overlap

[Consensus identity batch 14](../RE-008-node115-consensus-identity-batch-14/README.md)
already reconstructs the QC set builder and key projector; it explicitly leaves
same-body instances with other callees unattributed. The three RE-017 packets
[nested-tree-key-projection](../RE-017-node115-nested-tree-key-projection/README.md),
[tracker-key-collector-capacity](../RE-017-node115-tracker-key-collector-capacity/README.md),
and [tracker-inner-key-build](../RE-017-node115-tracker-inner-key-build/README.md)
separately document selected tracker-side instructions. Their observations are
prior work, not new semantics here. The mapped inventory and empty
`research/catalogue/seed-candidates.json` were consulted; no seed defines a boundary.

This packet connects those two paths with a complete **856-byte instruction,
CFG and external-binding comparison**, then resolves the eight lookalikes
explicitly left open by batch 14. The QC key projector has a shared tracker-side
copy; its enclosing set builder must not be substituted for its eight similar
bodies merely because their address-masked bytes agree.

## Original observations

Coordinates below are link-time ELF VAs, with exclusive ends. `raw.tsv` retains
original FDE/CIE/LSDA coordinates and selected instruction bytes. The JSON retains
file offsets, whole-body hashes, every mask, all branch targets and call bindings.
Actual `.eh_frame` extents are parsed; nearest exported symbols are not names.

| Path | Original direct call chain |
| --- | --- |
| QC signer collection | `0x4e00673 -> 0x53492e0`; `0x534932a -> 0x5acc370` |
| Tracker key collection | `0x5377543 -> 0x5349140`; `0x534918a -> 0x5b7b900` |

The QC collector owner is `0x4e00160..0x4e00690`. The tracker owner at the
shown site is `0x5376f80..0x53779bb`. The two intermediate builders have
**different extents**, 415 and 412 bytes; no equality between them is asserted.
The full direct E8 census also finds two calls to the QC projector in
`0x4e2bbb0..0x4e2c157` (`0x4e2bde4`, `0x4e2be7f`), so it is not exclusive
to the QC set builder. That caller's semantic ownership is left unnamed.

The projector ranges `0x5acc370..0x5acc6c8` and
`0x5b7b900..0x5b7bc58` each decode into 206 instructions with 29 local
branch edges. All 29 targets are instruction boundaries and agree by offset.
They have **832/856 raw equal bytes**. Masking exactly eight four-byte fields
(four direct-call rel32 fields and four RIP displacement fields) makes the
remaining **824/824 bytes equal**. Crucially, every masked operand is then
resolved and compared; all destinations and all relocation slots agree:

- tree-step calls at relative offsets `+0x5f`, `+0x223`: `0x513b200`;
- vector growth at `+0x2b5`: `0x5963a10`;
- unwind continuation at `+0x353`: `0x63f0a50`;
- relative slots: `0x64df498 -> 0x141e264`,
  `0x64df480 -> 0x6355830`, `0x64df4a0 -> 0x635de30`.
  The first slot occurs twice. These are unique symbol-free ELF RELATIVE records,
  interpreted statically, not observed runtime bindings.

The 96-byte input advance (`+0x4b`, `+0x200`), 16+4-byte key loads
(`+0x6d`, `+0x74`), 20-byte output advance (`+0x1bf`) and growth element
size (`+0x2a9`) therefore transfer between these **specific two bodies**.
Prior semantic descriptions still assume well-formed iterators and normal
helper behavior. Identical bodies do not establish identical caller inputs.

For the 415-byte builder family, all nine have 96 instructions, ten local
branches and nine four-byte address fields. Seven fields bind identically:
allocation/deallocation/failure/unwind, tree bulk load `0x4ca9730`, and short
sort `0x53e5830`. The other two fields distinguish these seven classes:

| Builder(s) | Vector-producing callee at +0x4a | Long-sort callee via RELATIVE slot at +0x167 |
| --- | --- | --- |
| `0x5345700` | `0x5b9dab0` | `0x36e2eb0` |
| `0x53458a0` | `0x5b874a0` | `0x4f3cef0` |
| `0x5345da0` | `0x5ba1dd0` | `0x36fe7d0` |
| `0x53471d0`, `0x5348fa0` | `0x5b885c0` | `0x36f6870` |
| `0x5347960`, `0x5347fe0` | `0x5b775f0` | `0x4f3cef0` |
| **QC `0x53492e0`** | **`0x5acc370`** | **`0x4f3cef0`** |
| `0x53499d0` | `0x5b9d2b0` | `0x4f3cef0` |

Within each two-member class, complete normalized bodies, local CFG and exact
external bindings agree. Between classes at least one bound destination differs.
This establishes a concrete reuse boundary, not original Rust monomorph names.
The bridge packet `RE-011-i3917-bridge-fde-wave4` already owns the reconstruction
of `0x5345700`; no new bridge implementation is claimed.

## Reproduce and controls

From the repository root, Python 3.12.3, Capstone 5.0.7 and the repository's
`tools/elf_index.py` / `tools/fde_extents.py`; no compiler or packages fetched:

```sh
P=research/work-items/RE-008-i3926-consensus-ownership-qc-key-projectors
PYTHONDONTWRITEBYTECODE=1 python3 "$P/check.py"
PYTHONDONTWRITEBYTECODE=1 python3 -O "$P/check.py"
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

The verifier authenticates the entire target before analysis and re-derives both
retained outputs without overwriting them. `--record` only creates missing
snapshot files; existing snapshots must still compare equal. `offline.log`
retains actual focused results and repository-check status.

The shape search examines 61 FDEs of length 415 and 31 of length 856. It excludes
22 incompatible shapes: 14 indirect jumps, two non-disp32 RIP forms and six
external non-call control transfers. None has the canonical instruction/control
shape; these are explicit scope exclusions, not recovered functions. Twelve
selected FDEs decode completely. The E8 xref search scans `.text` for candidates,
then decodes each containing FDE from its start and confirms the call boundary:
19 accepted sites, zero rejected candidates. No RELATIVE relocation directly
addresses these twelve selected entries. This does not exclude computed calls,
non-RELATIVE pointers or unobserved entrypoints.

Controls bypass file hashes deliberately: changing a masked direct-call target
still matches structural bytes but fails binding equality; changing an allocator
RELATIVE addend by one fails binding equality; changing the output stride from
20 to 21 fails unmasked-byte equality; truncating the end by one byte fails the
FDE length check. Eight actual structural-match builders are natural negative
controls for QC helper identity. The baseline twin and two builder pairs are
positive controls. Assertions remain active under Python `-O` via explicit checks.

## Limits and next question

This is a static body-and-binding proof, not an independently compiled Rust
comparison. No new implementation bytes or component denominator are claimed.
FDEs establish unwind extents, not complete semantic ownership. LSDA contents,
CFI equivalence, helper bodies, allocator behavior, return-address-sensitive
behavior, runtime relocations and whole-ELF identity remain unmeasured here.
Crypto, signing and live admission are outside scope. No gate changes.

Next: use the established projector sharing to close the unmatched QC collector
`0x4e00160` (batch 14's 1,307-byte candidate versus the 1,328-byte target), while
preserving its separate ring/tree membership checks and exact helper bindings.

Repository sync limitation: the initial pull returned `fatal: fetch-pack: invalid
index-pack output`; bounded fetch attempts timed out at 45 and 60 seconds
(exit 124, empty diagnostic logs). A subsequent read found both HEAD and
origin/main at `8409173c6cb66551396240d752e8c47772b1df9b` with a recorded
fast-forward. Its changes were inspected for overlap; no selected helper work
was added. No successful final network freshness check is claimed.

# RE-001 / #11362 / #3929: Exchange map visitor at 0x2fd7260

## Scope and result

Worker 03; component `exchange`; static Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses below are ELF virtual addresses; ends are exclusive.

**Semantic owner: Exchange deserialization.** The supported function description is
an Exchange map visitor instantiated with rmp-serde map access. The likely Rust
source role is the serde-derived `Visitor::visit_map` for Exchange; this is an
inference from the caller ABI, field dispatch and diagnostics, **not a recovered
symbol or an exact source-file attribution**. The original private type path,
macro expansion and mangled symbol remain unknown. Do not classify this entire
extent as dependency-owned merely because its panic locations name rmp-serde.

Existing packets already identified the Exchange map reader and selected children.
The new increment is a complete extent-local call/reference census, a whole
executable-section direct-call search, relocation-resolved source-location
records, and the caller/dispatch evidence needed to distinguish the instantiated
owner from inlined dependency code. This does not claim a newly discovered reader,
reconstructed implementation, exact original source owner, or completed issue.

## Observations

- `.eh_frame` establishes `0x2fd7260..0x2fe66a2`, **62,530 bytes**.
  Linear Capstone decoding covers all bytes in **13,382 instructions**; this is
  not a recovered CFG or proof that every instruction is reachable.
- The executable-section E8 search finds exactly one candidate direct call,
  `0x32cb0dc`, validated at an instruction boundary by decoding its enclosing
  FDE `0x32caf70..0x32d0916`. Its bytes are `e87fc1d0ff`.
  Indirect callers and tail-call callers are not enumerated.
- That caller separates fixed map markers from fixed array markers at
  `0x32cafed..0x32cb01c`. The map path masks the low nibble, checks/decrements
  depth at `0x32cb0a0..0x32cb0b4`, builds a descriptor containing the deserializer
  pointer and map count at stack `+0xbfa0/+0xbfa8`, and passes that descriptor in
  RSI to the selected function. The callee reads its count at RSI+8.
  This supports a visitor receiving map access, rather than a general
  `deserialize_any` entry receiving the original deserializer.
- The field selector uses the relative i32 table at `0x655820`; the contiguous
  run of entries whose targets fall inside this FDE has **60 entries**. This
  measurement alone does not establish the selector's entire legal domain.
  Entry 0 goes to `0x2fd78c1`, whose child call at `0x2fd78dc` is `0x332c430`;
  entry 57 goes to `0x2fd925a` (the prior tracker packet's `advt` arm).
- Diagnostic slices include `locus`, `perp_dexs`, `spot_books`, `agent_tracker`,
  `bridge2`, `staking`, `hyper_evm`, and `msc`. The packet records their addresses,
  LEA bytes, length-immediate bytes and exact slices. `ascii_prefix` values in
  the wider reference census are unbounded pool previews, not Rust string lengths.
- **383 calls:** 290 direct; 75 RIP-memory indirect, of which 51 resolve via
  ELF R_X86_64_RELATIVE records; 18 other indirect. The remaining 24 RIP-memory
  calls have no relative relocation resolution in this extractor. No helper
  semantics or imported-symbol resolution is implied by these counts.
- Six LEAs resolve to three Rust location records, all with the exact path
  `/home/ubuntu/hl/code_Mainnet/z_vendor/rmp-serde/src/decode.rs`:
  `0x6464f60` line 621 column 17, `0x6464fa8` line 588 column 17, and
  `0x6464f78` line 569 column 17. Their file-pointer words are zero in the
  file and resolve through RELATIVE relocations to `0x43ca47` (61 bytes).
  Those records establish included dependency code, not ownership of every byte.

## Ownership distinction and limits

For a single-owner inventory, the supported semantic allocation is `exchange`,
with rmp-serde as an included dependency and the checkpoint reader as a user.
The vendored public comparison source has map-marker handling that calls
`visitor.visit_map(&mut seq)` and checks the remaining map count. This supports
separating caller codec machinery from the type-specific visitor. Its line
numbers are not asserted to reproduce the private fork's source lines.

An exact original source-owner declaration remains blocked by absent private
symbols/source or a matched public reconstruction of this complete body. The
source-location evidence alone cannot decide which inlined operations originated
in the derive expansion versus the codec. No original code was reconstructed or
copied; the Python extractor is independently authored MIT code. All build,
behavior, normalized-comparison, full-component and whole-ELF gates remain open
for this packet. No registry, shared source, inventory or catalogue is changed.

## Replay and evidence

From repository root, using the authenticated artifact already present:

```sh
python3 -B research/work-items/RE-001-i11362-w03-exchange-map-owner/replay.py
```

Default replay is read-only and compares every regenerated measurement with
`measurements.json`; `--record` writes that file during packet authorship only.
It uses Python 3.12.3, Capstone 5.0.7 (x86-64, detail on, skipdata off),
pyelftools 0.33 (ELF sections/RELA), and the repository's digest-recorded
`walk_eh_frame` parser. The initial extraction independently used pyelftools
`EH_CFI_entries` and obtained the same selected bounds; replay uses the faster
repository parser. No captured executable is run. Raw bytes are kept inline
with the machine-readable evidence; no normalization masks are applied.

`provenance.json` records checkout HEAD and the fetched `origin/main` revision,
plus reference hashes and equality against that revision. All six selected
reference files are identical. The checkout was not switched, merged or reset.
The latest fetched reference checked was
`5978c354e7b99cf9945660656bae326472edcff3`.

Checks: `make -j2 doctor verify` passed (`checks.log`);
`make -j2 reproduce` passed (`reproduce.log`). The latter writes its ordinary
ignored `work/reproduced` outputs; all authored/committed files are in this
packet. Default replay verifies the target SHA-256, exact FDE bounds, complete
linear decode, dispatch entries 0 and 57 and recorded measurements. Its boundary
negative control rejects start+1 as an FDE start. Full suite/catalogue checks are
assigned to the coordinator. No build or runtime equivalence was tested.

Next question: recover the original visitor symbol or reproduce this complete
Exchange visitor with licensed sources to settle exact source ownership and
separate codec versus derive-generated machine instructions.

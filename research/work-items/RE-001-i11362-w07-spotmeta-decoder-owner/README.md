# RE-001 · #11362 / #3929 · worker 07: SpotMeta decoder ownership

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses below are ELF virtual addresses. Static inspection only; no captured
binary execution. New authored analysis code is MIT.

## Finding

Assign **`assets` as the instantiated-type owner** of `0x40a9490`:
it is the JSON struct decoder specialized for **`SpotMeta` (14 fields)**.
Its observed consumer is the `SpotClearinghouse` decoder, not its source owner.
The previous residual-ledger label `dependency:vendored-crates` conflates
inlined library paths with the ownership of the instantiated type.

Keep a separate source-layer annotation: **vendored `serde_json` struct
parsing plus the Serde-derived `SpotMeta` visitor**. The likely generic entry
is `serde_json::Deserializer::deserialize_struct`, specialized for the
SpotMeta visitor and a slice-backed reader. That exact Rust symbol and the
reader wrapper (`SliceRead` versus `StrRead`) are **inferred, not recovered
symbols**. An inlined wrapper could have the same body. Do not label every
byte first-party source or claim an exact dependency revision from this packet.

The assets assignment uses the named type and its concrete field vocabulary,
with the reviewed `l1/spot_meta.rs` scope. It does not use address proximity or
pretend this function itself contains a first-party panic path. The declaration
file is not directly encoded in this FDE. This resolves the useful ownership
classification but leaves exact source-symbol provenance open.

## Binary observations

- Actual `.eh_frame` FDE index **73271**, record VA **0x12890c4**, describes
  **`0x40a9490..0x40b0d7e`**, **30,958 bytes**. `measurements.json` retains the
  parsed CIE, LSDA and next-index bound. All **5,147 instructions** decode;
  the range ends before the next indexed start, rather than using that start
  to invent a body size. FDE extent is unwind scope, not source-level proof.
- Twelve instructions reference relocated pair **0x647b510**, pointing to
  **0x4576e0**, length **32**, `struct SpotMeta with 14 elements`.
  Raw instruction and pair bytes are retained. The sequence diagnostic and
  missing/duplicate-field data agree on the type.
- Entry instructions skip JSON whitespace using mask `0x100002600`, then test
  `[` at **0x40a9545** and `{` at **0x40a954e**. The reader holds input pointer,
  length and cursor at `+0x18`, `+0x20`, `+0x28`. Recursion bookkeeping is at
  `+0x48/+0x49`. These observations distinguish JSON from MessagePack decoding.
- Direct referenced field bytes include `spot_infos` (**0x7c208f**),
  `token_infos` (**0x7c2099**), `token_id_to_token` (**0x7c20a4**),
  `token_to_approx_usdc_pxs` (**0x7c20e1**) and
  `token_name_to_canonical_deployer` (**0x4584a0**). `direct_data` records raw
  80-byte prefixes; those prefixes are not claimed to be string boundaries.
- Six panic Location references resolve to captured paths ending in
  `z_vendor/serde_json/src/de.rs` (**1838:17**, **1849:17**) and
  `z_vendor/serde_json/src/read.rs` (**570:9**). Their presence proves library
  code in the body, not exclusive dependency ownership.
- Exactly two validated direct rel32 call sites to the entry were found:
  **0x406b4b0** (`e8dbdf0300`) and **0x406b891** (`e8fadb0300`), both inside
  **0x406a900..0x406ee5b**. This caller names
  `struct SpotClearinghouse with 14 elements`. Raw caller contexts preserve
  the input pointer in RSI and return buffer in RDI. The first call follows
  a `:` check; the second supplies the sequence-path input pointer.
- The target contains **238 external-to-range call sites**, plus one
  register-indirect dispatch jump (`jmp rax`). There are **62 resolved numeric
  destinations**; dynamic `memcpy` slots are named from ELF relocations.
  Two register-indirect calls (`r12`, `r15`) remain unresolved. All sites and
  bytes are retained rather than giving them guessed helper names.
- Full linear decoding from all **135,313 `.text` FDE starts** completed with
  **zero undecoded tails**. It found no literal address-taking of the target
  entry. `.rela.dyn` has no relative pointers into this target range. Direct
  rel32 callers are found by byte prefilter and then validated by decoding
  from the containing FDE start, avoiding embedded-byte false positives.

## Source comparison and ownership rule

The already licensed local `serde_json-1.0.152/src/de.rs` reference has the
`deserialize_struct` dispatch on `[` / `{`, visitor sequence/map calls and
recursion checks corresponding to the observed body. This is semantic source
correlation, **not** a build comparison or version identification. Exact
reference hashes are in `environment.json`; no reference source was copied.
The `SpotMeta` declaration/source placement is corroborated by existing #115
assets packets, including `RE-004-i3908-spot-meta-and-px-diff` and
`RE-004-node115-stream-e1-byte-matches`; those are supporting context, not
substitutes for this packet's freshly extracted decoder evidence.

Rule: assign the instantiated-type scope (`assets`) once; record the generic
library source separately, and record `SpotClearinghouse` as a consumer.
The generic body and visitor are intertwined by inlining; no bytewise
first-party/dependency split is established. No registry or gate is changed.

## Replay and checks

From repository root:

```sh
python3 research/work-items/RE-001-i11362-w07-spotmeta-decoder-owner/replay.py
(cd research/work-items/RE-001-i11362-w07-spotmeta-decoder-owner && sha256sum -c MANIFEST.sha256)
```

The default is read-only comparison against `measurements.json`. `--write`
regenerates that file only. Requires Python 3.12.3, Capstone 5.0.7 and
pyelftools 0.33; uses repository `tools/fde_extents.py` / `tools/elf_index.py`
(hash-pinned in the environment record). Capstone x86-64, Intel syntax,
no skip-data, no normalization, no execution, no network, one analysis process.
Full image SHA is checked before parsing. Four altered saved-evidence controls
(digest, FDE, caller deletion, invented pointer) must be rejected.

Checks performed: `make -j2 doctor`, `make -j2 verify`, `make -j2 reproduce`,
and default replay; outputs are retained in the corresponding logs.
Doctor reports no Ghidra installation; this analysis uses installed native
static tools and does not require it. The coordinator owns final full-suite
and catalogue validation. No builds or reconstructed behavior claims.

Baseline HEAD `5dff521f49e4dac360588374c08b7885b7f46bb5` was preserved.
`git fetch origin main` yielded `5978c354e7b99cf9945660656bae326472edcff3`.
A focused `git grep` on that revision still found only the generic residual
labels and the decoder-type-name record for this address, no exact ownership
packet. There is no registered byte window with decimal start `67802256` in
that revision's `research/byte-windows`. The target identity, FDE parser hashes
and assets scope agree with fetched main; full component files differ and
both hashes are retained. No pull, merge, reset, switch or push was performed.

## Limits and next question

This is static ownership evidence, not equivalence, reconstruction or a
full-scope gate. No exact mangled symbol or first-party declaration path is
recoverable from these references alone. Indirect register calls, computed
address-taking, references from code without FDEs and dynamically populated
tables are not excluded. Linear decoding does not prove every CFG edge
reachable. Runtime effects and error behavior have not been exercised.
Next: independently reconstruct the named visitor and compare the complete
FDE with resolved helper/data closure to settle the exact generic boundary.

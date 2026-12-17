# RE-001 / #11362 / #3929: owner of node #115 `0x3efb050`

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component proposed: **exchange**. No registry, catalogue, implementation, or gate changes.
All addresses below are ELF virtual addresses, without a runtime rebase.
Source checkout and fetched `origin/main` revisions are in `environment.json`.
New independently authored analysis code and documentation: MIT.

## Finding and ownership distinction

The body is **the 59-field Exchange JSON object/map deserializer**. This is a
schema/type attribution backed by the caller's explicit `struct Exchange with
59 elements` diagnostic and a complete dispatch-index-to-field-name table.
Assigning the body to component `exchange` is a strong inference from that
attribution. `ownership.json` records the proposed assignment separately from
observations and unresolved source identity.

The source-level spelling `<...Exchange...Visitor as serde::de::Visitor>::visit_map`
is a useful interpretation, **not a recovered symbol**. Its original Rust
symbol, declaration file/line, macro implementation and exact macro revision
remain unresolved. The body is consistent with generated schema-specific
visitor code specialized for JSON, with inlined parser operations. The actual
source location observed inside it is vendored `serde_json/src/read.rs:570:9`.
That location identifies the inlined reader operation; it does not establish
that all 77,663 bytes originate in a generic serde_json source function.
No exact source-owner claim is made beyond that observed location.

Rule proposed for #3929: attribute a schema-specific instantiated body to its
first-party schema and retain inlined dependency provenance separately. Do not
convert a parser panic location into ownership of the entire enclosing body.
This packet does not resolve the issue-wide ownership denominator.

## New evidence beyond prior packets

The prior `RE-009-abci-state-read-115` packet traced a selected Exchange map
route and `locus`; the replay-delay, JSON-root-cadence and scheduled-cancel
packets traced selected nested fields. They did not provide the full 59-index
field table or distinguish source-location ownership from instantiation.
The residual-ledger label `dependency:vendored-crates` is a historical
classification lead, not an exact source symbol. Those packets remain unchanged.
The final fetched-main search is recorded in `checks.txt`.

* `.eh_frame` FDE `0x1271c44`, CIE `0x103d604`, describes
  `[0x3efb050,0x3f0dfaf)`, length **77,663**, LSDA `0x310670`.
  File offset is `0x3efa050`. `measurements.json` includes raw FDE bytes and the
  body SHA-256. GNU readelf independently confirms the range in `readelf-fdes.txt`
  (its FDE record offsets are section-relative; the addresses above are VAs).
  Linear Capstone decoding consumes all 15,374 instructions without skip-data.
  An FDE and linear decode do not establish a complete CFG or every cold fragment.
* Exhaustive E8/E9 candidate search across executable ELF sections, followed by
  instruction-boundary validation from each containing FDE, finds **one direct
  caller**: `0x40909db`, in `[0x40908e0,0x4093e93)`. At `0x409099a` the caller
  compares the next character with `{` (`0x7b`); the selected route reaches
  that call. Its array/sequence route is separate.
* The same caller references descriptor `0x647d590` at `0x4090c3a`.
  Its pointer is an `R_X86_64_RELATIVE` relocation, not the zero bytes stored
  in the ELF. Resolving it yields exactly `struct Exchange with 59 elements`.
  Both the raw descriptor and relocation addend are retained.
* The target calls selector `0x3bda740` at `0x3efb3b8`, reads its result byte,
  then uses the signed relative table at `0x7becd4` at `0x3efb3d3..0x3efb3da`.
  All 60 table entries point to decoded instructions in the target body.
  For indices **0 through 58**, replay follows the first `jne` guard to the
  duplicate-field handler and decodes its literal pointer and length.
  `fields.tsv` preserves every index, branch address/bytes, duplicate-handler
  address, slice-setup bytes and exact name. There are **59 distinct names**:
  index 0 `locus`, 1 `perp_dexs`, 8 `bridge2`, 31 `hyper_evm`, 57 `advt`,
  58 `msc`, among others. Entry 59 is recorded without claiming a full
  reconstruction of its handling. This is the principal new bounded result.
* At `0x3f0a83f`, a RIP-relative LEA references Location `0x647dd08`.
  Its relocation points to the 60-byte build path
  `/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/read.rs`; its line and
  column are 570 and 9. The caller references the same Location and also
  `serde_json/src/de.rs:1838:17` and `:1849:17`. No filename is inferred from
  neighboring functions. The location scan covers direct RIP-relative LEAs,
  not every possible pointer flow.
* `calls.tsv` contains every decoded call in the target, caller and selector:
  719 total. The target has **487 calls: 411 direct, 58 RIP-relative indirect,
  and 18 register-indirect**. RIP slots are resolved only where a relative
  relocation supplies an addend. Register calls remain unresolved. TSV `-` denotes an absent/unresolved value. No relative
  relocation points to any of the three entry addresses; this does not prove
  absence of every possible indirect caller. Helper ownership is not inferred
  merely from being called here.

## Reproduce

From the repository root, with the authenticated artifact present:

```sh
python3 -B research/work-items/RE-001-i11362-w01-exchange-json-map-owner/replay.py
```

Default replay reads only the target and repository files, regenerates evidence
in memory, compares the four measured tables/text files plus measurements JSON,
and verifies the packet manifest. `--write` regenerates only packet evidence.
No captured binary is executed. No build, network, key, chain or service action
is part of replay. Tool versions, parser hashes and options are in
`environment.json`. GNU readelf's independent command is in `checks.txt`.

Positive checks bind the full artifact digest, three FDE ranges, complete linear
decode, unique direct caller, relocated type diagnostic, table targets and 59
field identities. Negative controls mutate a body byte and reject the resulting
body digest, and show that entry+1 cannot satisfy the exact FDE-start pin.
Full regenerated-output comparison and manifest hashes also detect evidence drift.

`make doctor`, `make verify`, `make reproduce` and focused replay passed; see
`checks.txt`. Full suite/catalogue checks remain with the coordinator as assigned.
The optional doctor findings (no Ghidra, no Rust 1.94.1, incomplete exact-rebuild
provenance) do not prevent this static binutils/Capstone task. Rust 1.95.0 is
available; no Rust compilation is claimed.

## Limits and next question

No original proprietary source was copied, and no reconstruction or equivalence
claim is made. This is one function's ownership evidence, not coverage of the
Exchange component. Full caller closure, indirect targets, all control-flow and
error paths, field layouts and serialization compatibility remain unproved.
The precise source-level function identity remains open; next establish it from
licensed matching derive/parser provenance or independent symbol/type evidence,
without treating the single panic path as the answer.

# RE-001 / #11362 / #3929: owner of 0x1d793e0

Component: **staking**. Target: Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Authored analysis code and documentation: MIT. Static analysis only.

## Result and ownership rule

Assign `0x1d793e0..0x1d7f619` to the **CStaking map-deserialization
visitor instantiated with serde_json's slice reader**. The concrete type
is observed through the caller's error-formatting vtable, not guessed from
neighboring functions or from a panic path. The descriptive Rust role is
`CStaking`'s generated `serde::de::Visitor::visit_map`; this is a semantic
identification, not a recovered mangled symbol or exact original source spelling.

For component accounting its owner is **staking**, with serde/serde_derive
providing the generated deserialization pattern and serde_json providing the
instantiated map access and reader helpers. Do not reassign this complete
25,145-byte FDE to serde_json merely because it contains an inlined reader
panic. The body has type-specific field dispatch, duplicate/missing-field
handling, defaults and construction of CStaking. This does not attribute every
inlined instruction to first-party handwritten source.

The exact first-party source file/line and macro version remain unknown.
The concrete type and map role are established; compiler naming and source
provenance beyond the observed dependency path are not claimed.

## Evidence

All coordinates are ELF virtual addresses. `measurements.json` contains
unmasked body hash, original FDE row, complete call list, RIP-relative operands,
relocation resolution, compact supporting disassembly and the type chain.

* FDE `.eh_frame+0x408014`: `0x1d793e0..0x1d7f619`, 25,145 bytes;
  body SHA-256 `b61907d78b96b2451f187bebbc48e32745b259fd8921bc0d28b1938f819ab1c2`.
  Capstone decodes 5,121 instructions consuming the entire extent.
* A scan of every E8/E9 byte in `.text`, followed by decoding each candidate's
  containing FDE from its entry, finds one direct caller: `0x1e91f0b` in
  `0x1e91e20..0x1e93668`. There are no rejected byte candidates and no
  R_X86_64_RELATIVE relocations targeting the entry.
* That caller compares its input byte with `[` at `0x1e91ec1` and `{` at
  `0x1e91eca`. The object branch advances the reader and calls this function.
  Its invalid-type branch loads vtable `0x6424dd0` at `0x1e9243a`.
  The relocation at vtable slot `+0x18` resolves to `0x2c7d5b0`.
  That method passes exactly 15 bytes at `0x7b9e50`: **`struct CStaking`**.
* The map loop calls `0x1db9350` (key-presence helper), obtains a string via
  relocation-backed call `0x1d7958e`, then calls `0x2ba7990` to classify the
  key. The helper tests `}`, `"`, and `,`; its byte offsets and first-key
  flag match JSON object parsing. This is corroborated by the caller's
  object/sequence dispatch, not inferred from a generic field-name string.
* Missing `stakes` handling at `0x1d7ae73` takes the field pointer
  `0x5d3423` and constructs a missing-field error. Duplicate `gms` handling
  at `0x1d7c613` takes `0x5d3597`; the compact disassembly preserves the
  field lengths and error-format references. Other references include
  `validator_to_profile`, `jailed_signers`, `native_token_reserve`,
  `pending_withdrawals`, `lsc`, and `vms`. JSON string previews in the raw
  reference list may include adjacent pooled strings; they are not counted
  as exact Rust string lengths.
* The only direct RIP-referenced printable pointer/length location descriptor
  found by the replay in this FDE is at `0x64229e8`, loaded at `0x1d7ee71`:
  `/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/read.rs:570:9`.
  Its raw pointer is zero on disk; R_X86_64_RELATIVE supplies `0x4365e0`.
  This is binary-embedded build provenance, not a host path inspected here.
* All 221 calls are recorded: 200 direct and 21 RIP-indirect. Their target
  FDEs and relative/external relocation records are retained where present.
  Helpers and unwind/allocator calls retain their own ownership.

## Source versus instantiated owner

Licensed reference code already in the repository corroborates the roles:
`src/global-constants/vendor/serde_json-1.0.152/src/de.rs` implements
`deserialize_struct` with `[`/`{` branches calling `visit_seq`/`visit_map` and
`MapAccess::next_key_seed` with the observed punctuation logic.
Its `read.rs` has `SliceRead::discard` at line 570 and position handling
immediately below it. `src/node-runtime/vendor/serde_derive-1.0.229/src/de/struct_.rs`
generates a type-specific `visit_map` with duplicate checks, key dispatch and
missing-field extraction. These are reference mechanisms, **not proof that
those published versions equal the target forks**. File hashes are in
`checks.json`; no reference source is copied into this packet.

The previous `RE-008-node115-profile-clock-global-default` packet identifies
this function as one of seven writers of the same staking-state shape and
establishes its `lsc` default. The present packet adds the concrete type chain,
JSON reader specialization, caller and dependency-path distinction. The prior
largest-FDE packet established bounds only. Neither prior packet is modified.

## Replay and checks

From repository root:

```sh
python3 -B research/work-items/RE-001-i11362-w09-staking-map-owner/replay.py
```

Requires Python, pyelftools, Capstone and GNU readelf. Versions, source revision,
latest fetched origin/main revision, exact options and validation outcomes are
in `checks.json`. The default replay reads the pinned ELF, checks its digest,
uses `readelf --debug-dump=frames`, decodes x86-64 with Capstone detail enabled,
recomputes every measurement and compares it to `measurements.json`.
`--write` regenerates only that JSON. No normalization masks are applied.
Three independent in-memory controls must fail the type-chain assertions:
change the type-name byte, change the direct call displacement, and change the
caller vtable-reference displacement. The captured ELF is never modified or run.

`make -j2 doctor verify` and `make -j2 reproduce` passed; logs were redirected
to ignored `work/` and their hashes/tails are retained in `checks.json`.
Full suite and catalogue validation are coordinator-owned per assignment.

## Limits and next question

No implementation, byte-equivalence, runtime behavior or whole-component gate
is claimed. The FDE's linear decode is not a proof that every instruction is
reachable. The direct caller scan does not recover register-indirect callers,
computed pointers, or every possible non-relative relocation. Panic-descriptor
inspection is restricted to direct RIP references, not arbitrary dataflow.
The exact fully qualified first-party type path, original function symbol,
serde fork revisions, all field offsets, and transitive helper closure remain
unresolved. The next bounded task is to trace this caller's upstream users to
identify which file/input path deserializes CStaking; this packet establishes
JSON representation but does not claim a snapshot or network entrypoint.

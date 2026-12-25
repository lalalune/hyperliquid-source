# RE-002 #3929 · unicode-ident host binding and Chain JSON placement

Linux x86-64 node #115, ELF virtual addresses, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `3ec973d625a1aced38545d4d46000651ed099323`. Component foundation,
vendored-crates. Static analysis only.

## Question and result

Does the node-runtime unicode-ident patch establish native XID code in the
capture? No. The reconstruction uses it in host procedural macros. The new
native result is a disjoint placement check of two JSON enum readers generated
along that derive path. Both were registered with residual differences.

| ELF start | Reader | Catalogue equal | Fresh object equal | Predicted fields | After placement |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x525d780 | VariantAccess, object form | 382/385 | 362/385 | 6 | 385/385 |
| 0x525dbb0 | UnitVariantAccess, string form | 284/291 | 260/291 | 8 | 291/291 |

Coordinator candidates are the existing `node115-serde-mono3-vendored-crates-`
rows with those address suffixes. Combined improvement against the catalogue
would be 10 bytes, zero new extent. The 54 differences in the log refer to
fresh ET_REL objects, with zero-filled fields. The earlier comparison used a
different baseline. No offset list was assumed from the catalogue. No coverage,
registry, implementation or gate edits.

## Host observations

* `src/node-runtime/vendor/unicode-ident-1.0.27` records Git revision
  `c1ac3afb721f3cea6527bc2255340a04d0de3ca0`, Unicode 18.0.0 and
  (MIT OR Apache-2.0) AND Unicode-3.0. All 23 files in its Cargo checksum
  inventory match. The archive digest in the log is metadata. This checks
  consistency with the imported inventory only. No independent upstream
  archive authentication or evidence of a private fork.
* The root patch and the existing RE-012-node115-third-json-readers
  manifest resolve to that same directory. The crate declares no features.
  proc-macro2 1.0.107 fallback.rs and syn 3.0.10 ident.rs call both XID
  functions. The locked packages agree through serde_derive and serde 1.0.229.
  Cargo tree excluding proc macros removes unicode-ident. This does not say
  which fallback branches ran while deriving this enum.
* On the base, `cargo +1.95.0 tree --offline --locked -i unicode-ident`
  in src/node-runtime failed because the lock was stale. The verifier resolves
  the real manifest in work/ with sibling path dependencies symlinked,
  checks the node115-db / shlex 1.3.0 delta and repeats locked. No original
  lock changes. The independent RE-012 experiment builds locked with
  serde_json 1.0.154 (raw_value, unbounded_depth). The runtime lock has
  1.0.152. Its release profile also differs.
* Neither RE-002-node115-vendor-inventory/inventory.json nor
  RE-002-build-provenance/provenance-115.json nor the ELF spells
  unicode-ident or unicode_ident. More directly, the three complete table
  payloads (511, 1793 and 8064 bytes) each occur once in the built
  serde_derive shared object and zero times in the capture. This excludes
  intact copies of these arrays. Other versions, transformations and the
  original host toolchain dependency graph remain open.

## Native evidence and inference

The node-runtime gossip_config/file.rs JSON reader derives Deserialize for
GossipConfigFile with a cli.rs Chain field. The existing RE-012 build models
the same enum and wire struct. Its replay already identified the field
readers. RE-010-alt-action-deserializers registered 0x57c23c0 under the
shape-compatible SignatureTrackerName label. The new comparison retains the
prior matches and tests the actual destinations of the two seed readers.

* Fresh Rust symbol relocations and decoded calls agree from 0x52623d1
  and 0x52629e0 into 0x57c23c0 and from 0x57c249a and 0x57c243f into the
  two measured readers. The caller, enum and visitor are context only.
  Their 493, 67 and 7 raw differences remain outside this placement claim.
  The Chain interpretation is specific to this path. The original type name
  and sharing with other monomorphizations remain unknown.
* For each measured FDE check the indexed extent against signed PC-relative
  start and range in .eh_frame, the catalogue body digest, continuous
  Capstone decoding and internal direct branch boundaries. Predict four-byte
  fields as S + A - P, using the GOT slot for GOTPCREL. The log includes
  compiler bytes, target bytes, differences, symbol roles, types, addends and
  predictions. No final masks or target operand transplantation.
* Six addresses come from disjoint peer 0x525da90. Check helper hashes,
  both GOT RELATIVE destinations and the panic location. The same location
  slot is predicted for both readers. The compiled read.rs coordinate
  597:9 **differs** from 570:9 in the target, consistent with
  RE-002-node115-deps-wave-json-version. Predicting the slot does not
  reproduce the source location record.
* Among four complete visitor matches outside the two compiler fields,
  predict the copy nearest the enum caller. Independently check its ordered
  four RELATIVE string slices at 0x64b0908 and unknown_variant edge.
  For the Expected vtable predict the next 32-byte slot after the peer's
  table. Verify the compiled zero-size header and +24 Chain Expected::fmt
  relocation against the target RELATIVE method and its 18-byte
  variant identifier literal adjacent to enum Chain. Proximity and table
  ordering are local hypotheses tested by the held-out operands, not linker
  rules. Duplicate strings and bodies alone would be ambiguous.
* Wrong-visitor controls redirect each comparison input to another real
  matching visitor at 0x46826b0. Both fail, as do flipped first opcodes.
  No mutated data is executed or saved. Unwind equivalence, full helper
  closure, original feature pins and private changes remain open. Next,
  resolve the enum caller's switch and cleanup references independently.

## Replay and evidence

From repository root with the authenticated ELF and existing FDE index.
Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, rustc 1.95.0
(59807616e), Cargo 1.95.0. The verifier runs offline Cargo rustc on the
existing gossip harness, two jobs, release opt 3, ThinLTO, overflow checks,
eight codegen units, v0 mangling, saved objects and linker=true. No captured
program runs.

```sh
P=research/work-items/RE-002-node115-local23-unicode-ident-proof
python3 "$P/verify.py" > work/local23-unicode-ident.log &&
cmp "$P/offline.log" work/local23-unicode-ident.log &&
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Base checks were `make doctor` (analysis ready, exact rebuild incomplete)
and `make verify` (first shell timed out, retry passed 39 imports and
17,404 packet manifests). Only this README, verify.py, offline.log and
their manifest are added. Full integration validation remains with review.

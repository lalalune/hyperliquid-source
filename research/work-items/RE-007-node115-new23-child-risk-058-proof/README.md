# RE-007 #3916 · node #115 side_margin_l1 placement proof

Worker new23-child-risk-058, risk, non-UI. Tested on Linux x86-64 base
`ad6844e07f14ab6dfd197ca8284240c0fc5a440e` with artifact
`artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Question and change

Can independent peers predict the 12 masked references in the registered
risk window `node115-risk-side-margin-swap-4483920`? The
[existing comparison](../RE-007-i3916-risk-side-margin-swap/README.md)
lists observed destinations but masks 48 bytes. The
[resting debit study](../RE-010-i3919-exchange-resting-debit/README.md)
checks behavior. This packet adds an offline verifier, its raw log, this
account and a manifest. It rebuilds the existing MIT child package, resolves
its anonymous section references and tests placement equations without
writing any linked code. No new source window, registry or gate change.

## Observations

The verifier parses .eh_frame and traverses direct branches from each entry
with Capstone 5.0.7, checking full decode, instruction boundaries and
reachability. Calls are treated as returning for traversal, with no
exception edges. The following anchors are outside the tested body.

* In the 4671-byte caller starting at 0x447fe90, the dynamic relative
  relocation behind call 0x4480c14 gives the subject entry 0x4483920.
  Call 0x447ff23 supplies the predicate slot.
* The 189-byte resting-side FDE at 0x4483860 supplies three direct map
  calls, a bounds location and the panic slot. The 851-byte leverage
  update at 0x44831a0 independently agrees on both position calls.
  Its LEAs at 0x44833e5 and 0x4483449 supply two quantity locations.
  Both report paths reference one slot.
* The release object from src/node115-risk-side-margin-swap/l1 uses
  indexmap 2.10.0 and side_margin_sink. Its three PLT32 section symbols
  resolve by method, five GOTPCREL symbols by external name, and four
  PC32 references by following the nested R_X86_64_64 file relocation
  and matching file, line and column. Only the vendor path prefix is
  normalized to indexmap/src/map.rs for identity. The object and target
  store different absolute paths and lengths. The two Ntl references
  share one record, distinct from Sz and the map bounds check.
* For each field the verifier predicts S + A - P using the peer address
  (slot for GOT), ELF addend and caller-derived field VA. It reads the
  subject bytes for comparison only after all predictions. The 650-byte
  object has 608 raw equal bytes. All 602 outside fields match and all
  12 signed displacements agree, accounting for all 42 differences.
  offline.log includes unmodified section hex, relocation types 4/9/2,
  symbols or data identities, predicted bytes and helper extents.

## Interpretation and limits

The peer roles and equivalence of the vendor paths are inferences. This
supports a placement candidate for the coordinator at [0x4483920,0x4483baa),
including the two distinct quantity report sites for Ntl and the Sz site.
No additional coverage bytes are requested. The proof depends on the
chosen peer identities and existing #115 helper entries. In particular,
the child's get section is 794 bytes versus 205 in the target. Equal
lengths for hash and get_index_of do not establish body equality either.
The sink functions are stand-ins. Callee reconstruction, linked data
equality, unwind byte equivalence, full risk semantics and whole-ELF
placement remain open. No captured code ran.

## Replay from repository root

```sh
set -e
p=research/work-items/RE-007-node115-new23-child-risk-058-proof
python3 "$p/verify.py" > work/058replay
cmp "$p/offline.log" work/058replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Two fresh builds with rustc +1.95.0 and two Cargo jobs produced identical
logs. Controls rejected three independent line corruptions in the compiled
ELF data, one low-bit corruption in each of 12 target displacements and
one entry opcode corruption in memory. The target controls run after the
digest check. The data controls leave the caller bytes untouched.

`make doctor` passed. Before packet edits `make verify` failed in
tools/verify_packets.py on src/node115-frame-stream/src/lib.rs at
989d665b6bf56d0d1cff0bdaa12b744fb720b766. After checkout refresh the
same check failed on src/evm-rpc/src/handlers.rs at the tested base.
Both are unrelated packet digest mismatches. Validation here is isolated.
The coordinator handles PR count, overlap and integration checks.

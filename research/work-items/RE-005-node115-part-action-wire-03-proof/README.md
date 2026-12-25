# RE-005 #3912 · MultiSig envelope branch at 0x2d3cc30

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf`. The submitted commit identifies
the tested delta. Boat's initial fast-forward stopped on missing LFS object
20c23ae5e42fe04fd0009ad94a81afa17d85696adc243f98129cf0d2b90c4e60.
Unrelated partial checkout changes were left unstaged. The crate had no
diff against HEAD or origin/main before this change.

## Scope

The dependency-free no_std crate's lib.rs already bounds the internal
selector and exposes name/index lookups. table.rs gives 92 Action records,
including multiSig at index 52. tests/contract.rs checks that binding.
RE-017-node115-action-admission-binding covers the getter and three gates.
RE-005-node115-action-multisig covers 0x4d90ee0 and 0x4d915c0 and has the
registered getter comparison. RE-010-node115-action-check-2bdb920 identifies
two later calls from this FDE. This work binds the earlier inline prefix
in this separate caller to a new envelope_route API and tests/envelope.rs.

## Observations

readelf and work/index/node-115-fde.tsv agree on [0x2d3cc30,0x2d3dd46)
and [0x36c2030,0x36c204e). offline.log gives the selected Capstone blocks,
including the common output path. ELF VAs are used throughout.

* 0x2d3cc51 compares a dword at input RSI+0x10 against 0xba. Inequality
  branches to 0x2d3cd94. On equality, R13 holds the input. Its +0x30
  pointer goes to RDI. A matching inner dword goes straight to 0x2d3cce9
  with BP=0x121. At 0x2d3cd87 BP becomes the first output word.
* Otherwise RBX (entry RCX) supplies 16+4 bytes compared to input +0x4c
  and +0x5c. MOVD zeroes both upper tails, PCMPEQB makes those equal,
  PAND folds the four tail comparisons into the first four lanes, and
  PMOVMSKB must give 0xffff. Mismatch changes BP to 0x12b.
* Equality reaches 0x2d3d0c8 with RDI intact. The 0x2d3d0ec RIP-relative
  call uses slot 0x64e7860, relocated to 0x36c2030. The qword selector
  subtracts 0x86, uses 20 on borrow and indexes bytes at 0x79dd60.
  The caller sends (AL & 6) != 2 back to the 0x121 output path.
  Classes 2 and 3 reach the +0x38 address copy and +0x4018 state read.

## Interpretation and limits

Signer and account names follow the related MultiSig evidence and the
0x10 displacement of this wrapper. LookupAccount denotes the continuation
only. Among 92 nominal inner words with matching addresses, 84 continue.
The nested class-3 entry exits before lookup. Corrupt high halves exercise
comparison widths only. At the unchecked getter, three out-of-domain
probe cases use the crate's explicit error policy. No native outcome is
claimed for those reads. This static model omits unrelated fields, other
branches, account resolution, authorization, signing and action execution.
No native execution, masks for code comparison, new registered bytes or
gate credit. Candidate for coordinator follow-up is the partial caller
0x2d3cc30, still without full compiler identity.

## Evidence

Change types: non-ui

Test results: run from repository root on Boat Linux AMD64 with two jobs.

```sh
make doctor
make verify
d=src/node115-action-admission-binding
p=research/work-items/RE-005-node115-part-action-wire-03-proof
cargo +1.95.0 test -j2 --offline --locked --manifest-path "$d/Cargo.toml"
cargo +1.95.0 test -j2 --offline --locked --manifest-path "$d/Cargo.toml" --release
cargo +1.95.0 clippy -j2 --offline --locked --manifest-path "$d/Cargo.toml" --all-targets -- -D warnings
python3 "$p/verify.py" >work/w3replay
diff -u "$p/offline.log" work/w3replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Offline evidence: doctor reported analysis ready and exact rebuild unavailable.
Pre-edit verify passed on the partially updated checkout. An initial edit to lib.rs failed verify because the RE-017 manifest pins it. Restored that file and moved the logic to envelope.rs, a standalone source module imported by path in the integration test and probe. It is not exported by the pinned library. tests.log retains
Cargo result lines after correcting a test closure lifetime error (E0597).
Six tests pass per profile. verify.py compiles probe.rs against lib.rs
with rustc -O and compares 14,490 routes to a manually interpreted CFG
using decoded operands and original class data. Each address position is
mutated separately, plus an equal case. After digest verification, flipping
bit 1 of class byte 0 changes one comparison and byte 20 changes 135
(134 aliases plus its nominal word). The same mutation at 52 changes zero,
an intentional blind spot of the early nesting branch.

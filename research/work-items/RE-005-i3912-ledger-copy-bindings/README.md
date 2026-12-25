# RE-005 issue 3912 · Rust bindings for disputed action-wire copies

Static Linux x86-64 node #115 only. The full SHA-256 of `artifacts/node/115/hl-node` is
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The isolated Rust builds use source revision `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
The candidate review uses revision `9a2a6afe921c4a56ff61f620fda1fd5f4cac156f`.
No captured code ran. No registry or acceptance gate is changed.

## Evidence and limits

The historical `scope.tsv` fixes 272 first-party action-wire copy registrations,
261,558 bytes and 243,648 raw equal bytes. The decoded caller census in
`ledger.tsv` contains 655 direct call, jump, LEA or relocated slot references.
All 272 have an incoming reference. These searches do not recover all indirect calls.
The recursive comparison uses the existing six-level copy comparator. Of these
copies, 141 pass that test, 108 have a first-level code conflict, 9 have
nested-only conflicts and 14 have a data conflict, including mixed cases.
`conflicts.tsv` preserves each original failure and both operand values.
The 11 removals and 12 additions at the review revision are recorded separately
in `pin3.json`. All 22 proposals below still have the old ID and both hashes.
The 273 entries at that revision are not treated as a fresh 272-row census.

The new comparison uses complete decoded .text FDEs. Two offline builds
reproduced the selected object export. `emit.py` identifies Rust symbols,
reads the ELF relocations and collects 239 sections including helper and
control sections. The 131,117-byte export includes two separately archived
Rust callers from RE-010-i3912-direct-action-serializers and
RE-005-i3912-pretty-labels. The remaining callers came from the new builds.
`unlinked.json` records source sections and their complete offset, width,
type, addend and referent lists. `unlinked.bin` contains only the pre-link
compiler bytes. All compared object relocation fields are zero. No projected
operand contributes to a raw score. The compiler sections cover existing
registrations, with no additional target extent.

| Proposed owner | FDEs | Bytes | Raw equal | Equal outside relocations |
| --- | ---: | ---: | ---: | ---: |
| action-wire | 14 | 16,606 | 15,029 | 14,910 |
| abci | 3 | 651 | 588 | 579 |
| l1-shared | 2 | 1,010 | 902 | 902 |
| orderbook | 1 | 217 | 196 | 193 |
| foundation, vendored-crates | 2 | 50 | 42 | 42 |
| Total | 22 | 18,534 | 16,757 | 16,626 |

All 16,626 fixed bytes agree, with 477 four-byte relocation fields and no
fully raw-equal caller. The old mixed placed donors had 17,021 raw equal
bytes. Using unplaced code therefore loses 264 raw matches and improves
the evidence for the actual referents. The original withheld Rule H
proposals stay withheld. The new evidence measures actual registered copies.

## Nine priority callers

The nine FDEs have 13,759 raw equal bytes out of 15,208, with all 13,644
fixed bytes equal. Eight freshly built callers have 143 of 176 direct
PLT32 sites with matching callee code outside compiler fields and matching
explicit data. The other 33 have different callee sizes in the same build.
`comparison.json` retains those failures, the alternate source instances,
independent Rust witnesses and nested comparisons. The nested list counts
compiler-section and destination pairs, including alternate instances.
It has 268 matching calls, 48 size mismatches and 4 calls lacking a selected
section. A local helper match does not imply a transitive match.

| FDE | What the source and witnesses establish |
| --- | --- |
| 0x2f10d70 | The archived 5,430-byte compact JSON OutcomeDeployOperation section matches. Six Index fields at +437, +720, +1510, +2020, +2367 and +2650 go to one 387-byte entry at 0x2ebf150. Both sibling payloads reach it. The unplaced 0x2ebb830 integer entry matches its code under relocations. The value call reaches the rebuilt 434-byte write_u64 at 0x2ee1ee0. The 396-byte str/u64 entry and the two original donor destinations fail. This witnesses code shape, without equating source-level Index and Oid types. |
| 0x44b2ac0 | Owned CValidatorAction calls the 1,124-byte registration profile at 0x4227790. The same-build 926-byte write_uint differs from the independently linked 901-byte instance. |
| 0x44b3e20 | Borrowed CValidatorAction calls the 630-byte profile at 0x4226b30. It shares the unsigned writer with that profile. The 1,966-byte same-build helper fails. The independent 626-byte FallibleWriter at 0x3d517e0 matches under its eight compiler relocations. |
| 0x44c4cb0 | VoteAbciDigestAction calls the 860-byte Signature serializer at 0x46e1690. GOT slot 0x64e4d08 relocates to the separate 398-byte impl-serde helper at 0x2eabb50. |
| 0x46c9b70 | The CancelByCloidAction list helper from the tagged build has 931 bytes. The Action build emits the same symbol at 935 bytes and matches 0x419bf60. Its element serializer matches 0x46c9f70. |
| 0x50c7b10 | Two owned OutcomeDeployOperation instances have the same outer shape. Nested destinations distinguish payloads and the collection wrappers. Seven payload calls retain size mismatches plus three unsigned-writer mismatches. |
| 0x5382f60 | The high borrowed CValidatorAction uses the 630-byte profile at 0x51a94e0. Five write_str calls and one write_uint require separate witnesses. |
| 0x53aa8d0 | UnvalidatedReferenceOracleConfigChange has a four-entry switch and eight single-byte keys, checked with sibling serializers. Separate MessagePack helpers account for its ten direct size disagreements. |
| 0x5a2fe40 | All four direct sites match the fresh build. The IPv4 serializer has 995 bytes, compared with 974 in the old donor. |

`bind.py` selects diagnostic destinations for 421 fields across the first
15 callers using other FDEs, literal and table searches, GOT records and
prior independently compiled helpers. The selection was developed after
examining the binary. It is a consistency check, not a blind linker test.
Seven field choices have indistinguishable same-region alternatives and
remain hypotheses. The extra seven role records have 56 observed fields
without placement predictions. `anchors.json` pins 42 separate helper
comparisons, 24 raw and 18 relocation-qualified only. Linked evidence is
used solely for these diagnostics. The 626-byte unplaced section in
`pin3-uint.bin` is the compiler output from the review revision's
RE-002-node115-thinlto-std-vendor-census-units packet. The original
checkout predates that packet. Replay checks the upstream slice when present.

## Data conflicts and ownership

`roles.py` rechecks 72 FDE hashes, caller paths, labels and mismatched
data for all 14 cases. The paths and names support the following inferences.

* 0x2914290 and 0x46d3550 are compact and pretty CreateSubAccountAction
  with name. The displaced RegisterReferrerAction model fails both strings.
* 0x25eacf0 and 0x51ad190 are Tif Debug reference formatters. The object
  proves five pointer entries and five lengths in order. Single-use code
  and swapping Alo and Ioc are negative controls.
* 0x14651b0 is a constant JSON body rejection diagnostic reached from
  JsonRejection. Its stand-in only models the message. 0x5c3edf0 formats
  an rmp ValueWriteError. The caller and literal evidence favors dependencies.
* 0x2415210, 0x4220170 and 0x54a9a40 write s or v under Locus.ust.s.
  They are assigned to abci following RE-009-i11359-compact-locus-ust.
  The meaning of the labels and the original type name remain open.
  0x2edfcf0 instead writes B or A for the side field of TwapState and
  FrontendOpenOrder. The orderbook assignment is shared with info-api callers.
* 0x2921010 and 0x44d4580 write UserNonce keys u and n in bridge withdrawal
  and vote-tracker paths, supporting l1-shared. The old b/s model fails.
* 0x59d83a0 writes expiresAfter under Envelope at 0x59230d0. The 333-byte
  helper uses the Option-newtype probe from the locked RE-009 wave12
  harness with the expiry key, while the first Envelope build gave a
  198-byte helper. Repeated probe fields only exercise generic codegen.
* The remaining 0x2940140 uses t under Order, with value helper 0x25db0d0.
  It belongs to the separate Order investigation and is excluded here.

## Reproduction

Run the static replay from the repository root with Capstone and pyelftools.
The build paths use Linux x86-64 rustc 1.95.0, LLVM 22.1.2 and Cargo offline.
The original source revision is required for a clean object rebuild because
the serializers in hex.rs and types.rs changed before the review revision.
Use this packet in an isolated checkout of the original revision and a fresh
build directory. The expiry probe uses a private copy of the locked harness.
The historical `--baseline` check also uses the original registry.

```sh
d=research/work-items/RE-005-i3912-ledger-copy-bindings
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 "$d"/audit.py
python3 "$d"/bind.py
python3 -m unittest -v tests.test_action_wire_ledger_copy_bindings
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
bash "$d"/build.sh work/ledger-clean
python3 "$d"/emit.py work/ledger-clean
python3 "$d"/audit.py --baseline
```

On the review revision or with the retained copies after integration, use `python3 "$d"/bind.py --candidate work/candidate.json`
to emit the 22 proposals with the full original candidate inside each.
The isolated older checkout used `--prior-snapshot` with those same records
read at the review revision. The command emits a proposal and leaves the registry untouched.
No source-type uniqueness, full action coverage, runtime, execution,
whole-ELF equivalence or completed milestone is claimed.

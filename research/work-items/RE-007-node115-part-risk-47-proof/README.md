# RE-007 #3916 node #115 settled outcome entry

Change types: non-ui

## Proof of change

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Candidate for risk registration by coordinator only, [0x3c033f0,0x3c03696).
The earlier RE-007-i3916-risk-relocations-wave1 description at 0x465cac0
parked a 558-byte rebuild against 678 bytes. RE-007-node115-risk-question-entry
left this callee unmatched. The latter crate's existing single main.rs unit
actually emits a full matching serializer with its locked ThinLTO profile,
serde 1.0.229 derive, serde_json 1.0.154, itoa 1.0.11 and tikv-jemallocator
0.6.0. No production edits or attribution of the earlier size difference.

## Observations

The verifier reads the two actual .eh_frame entries with zR pcrel sdata4
encoding, decodes both entire ranges and checks every direct jump lands on
an instruction within its range. The registered caller advances by 192,
loads a key from +184 and calls the candidate at 0x465cdfc. Within the
candidate the one-byte keys o/f/d appear in order. The first nested call
at 0x3c03496 uses the record base, then +168 goes to 0x4643ed0 and +144
to 0x4663600. Linked Rust and target key and newline bytes agree.

candidate.json stores the independent post-ThinLTO object body and its
relocations with observed target destinations. 600/678 bytes equal raw,
zero differences outside 22 four-byte fields (8 PC32, 9 PLT32, 5 GOTPCREL,
addend -4). All 88 masked bytes align with decoded RIP displacements or
direct call immediates. No local branches masked. The verifier rejects
a fee offset changed to +144 and a redirected nested call in target copies.
For the latter it checks destination consistency against the pristine
digest-bound disassembly, independent of the masked body comparison.

## Inferences and limits

OutcomeEntry, outer fee and description are inferred names. The new Rust
integration test exercises layout and pretty serialization through sots
with a maximum key, negative zero and escaped text. Only Rust ran.
The test does not establish target helper behavior. In particular the
crate's nested OutcomeSpec emitted 478 bytes versus 380 at 0x3c050b0.
Helper identity, GOT contents, panic metadata, CFI equivalence, original
container types and whole-node equivalence remain open. No gate credit.

## Test results and runtime logs

See offline.log for compact static disassembly, exact Cargo commands and
Rust test output. From repository root with Python 3.12 and rustc 1.95.0
use a dedicated work/build47out directory and run

    make doctor
    make verify
    p=research/work-items/RE-007-node115-part-risk-47-proof
    python3 "$p/verify.py"
    (cd "$p" && sha256sum -c MANIFEST.sha256)

Doctor reports analysis ready and exact rebuild unready. Vendored build
warnings include unexpected target_arch cfg values. Full suite and
registration are left to integration.
Tested checkout base ac7137e7e36c2a28c2816aa10296253ba150bc97 with this packet and integration test.

### Independent compiler replay

A second Linux build reproduced the full 678-byte object and all field
positions, kinds and targets. Rust symbol disambiguators, LLVM numeric
suffixes and anonymous constant hashes differed. The replay now assigns
those tokens consistent ordinal names and checks the remaining names,
anonymous constant indices and repeated-symbol relationships. It rejects
an added symbol suffix. The [original record](candidate.json) remains
unchanged. This normalization affects symbol metadata only.

# RE-007 #3916 risk • connected spot reservation on #115

Linux x86-64 node #115, ELF virtual addresses, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Final tested base `668936e31c520e6c4940a0b963c5bbdc6ecee29a`.
Boat initially failed to sync from 7f21f18d2f99514a8d8d5c84635931ecb883bada
(where make doctor and make verify passed), then synced before staging.
Replayed the connected verifier, log comparison, baseline tests and rebuild
on the final base. make doctor passed. make verify verified imports, then
failed on an unrelated upstream manifest. git show of the final base's
RE-001-node115-lu-bintableinit-caller-6sites/MANIFEST.sha256 records
bfb3bc890a24bd06d79428e8c9e59932b82b356c9e1f590bee28e951868a9079 for
tools/node115_lu_bintableinit_caller_6sites.py while its committed blob hashes
to b2a273547e6a1739ebb1b4c769e2949aa52645d870e5741fbba64841d4e11c92.
Packet-local sha256sum passed. No unrelated files changed.
Both progress tables already register all three functions. No new coverage
or gate changes. The seed catalogue has no inferred reference-address seeds.

## Change and question

Can the *same* order wrapper call both real Rust implementations, including
a mutating account path? The old ext fixture always multiplies and returns
wei != 0. The separate hold-reserve fixture's or_default cannot return a row.
The older try-hold manifest pins the caller, ext and Cargo files. Leave those
controls intact. New MIT files under src/node115-risk-spot-try-hold/connected
provide a replacement ext rlib and tests for the original src/main.rs.
The normal Cargo binary still uses its two ABI fixtures. Use verify.py
for the connected build. It uses the sibling hold-reserve locked, vendored
IndexMap 2.7.1 build (hashbrown 0.15.2), node115-base/src/l1_map.rs and
RE-004-i3908-b3-balance-and-spend-values/harness/l1/src/spot_meta.rs directly.
The latter supplies the actual spend function and metadata vectors.
No Cargo graph changes. The new reservation joins the two vector lengths
and user table in one owner and uses executable L1Map entry/default operations.

## Observations and inference

The verifier reads actual zR PC-relative signed FDE headers at the index
locations, checks bounds against emitted function sizes, decodes each
complete range and checks internal branch destinations. offline.log includes
object and target hex, all RELA rows and selected instructions. Types 2, 4
and 9 mean PC32, PLT32 and GOTPCREL. Each field spans four bytes.

| entry | raw equal | relocation fields | other differences |
| --- | --- | --- | --- |
| 0x3c0de20 | 110/118 | 2 | 0 |
| 0x3c479c0 | 253/277 | 6 | 0 |
| 0x3bf4b00 | 270/293 | 7 | 0 |

633/688 raw equal. Of 60 relocation bytes, five already agree. The caller's
two fields are independently checked. Peer calls at 0x3c0db13 (release)
and 0x3bfa36a select unique .got RELATIVE slots pointing to the matched
spend and raise FDEs. Map the compiled caller's undefined symbols to the
actual ext definitions. Predict slot + addend - field VA for each, giving
0x28d709f and 0x28d7c7f without using either caller displacement as input.
Incoming call 0x23f308e uses the unique slot for the wrapper. Coordinator
candidate for stronger evidence on existing 0x3c0de20 only, all 118 bytes
accounted for under these placements. No object or machine code is patched.

The caller inverts byte +0x2c and loads R9 from +0, R8 from +0x10.
Consequently the old field names are unsafe guides to constructing orders.

* Flag 0 selects pair word 1 and checked word0 × word16. Flag 1 selects
  pair word 0 and checked word0 × 10^(token[0x49] − token[0x48]), ignoring
  word16. Quote/base and size/price are inferred. Tests separate these with
  unequal words, decimal gap 2 and a maximal unused operand.
* A missing amount jumps past raise to tag 0x8000000000000012.
  Valid token and zero wei succeed before user lookup (tag +9), even on
  an empty map. Invalid quote token fails first. A missing user fails for
  nonzero wei. The metadata length at +0x28 relative to self+0x10 is also
  the raise limit at self+0x38.
* For an existing user the calls to 0x3ccabb0 and 0x3f16820 precede
  the sum and cap check. The registered entry/default interpretations
  predict a missing balance materializes even when the hold is refused.
  The connected tests distinguish this from product overflow and verify
  exact-cap success, cap excess and u64 addition overflow without overwrite.
  Direct helper targets and roles are checked, including hash, find and
  discard. The default-row interpretation depends on the existing L1Map
  reconstructions, not an observed target execution.

## Replay from root

```sh
make doctor
make verify
p=research/work-items/RE-007-node115-part-risk-30-proof
s=src/node115-risk-spot-try-hold
cargo +1.95.0 test --locked --offline --release -j2 --manifest-path $s/Cargo.toml --target-dir work/r30/original -q
python3 research/work-items/RE-007-node115-risk-spot-try-hold/verify.py --rebuild
python3 $p/verify.py >work/r30-replay.log
cmp $p/offline.log work/r30-replay.log
(cd $p && sha256sum -c MANIFEST.sha256)
```

Rust 1.95.0, opt-level 3, overflow checks on, one codegen unit. The verifier
logs versions, runs three connected tests, then rejects two corrupted input
copies (side XOR immediate and a GOT displacement inside a relocation).
Only independent Rust executes. The two original tests and original caller
rebuild also passed. No live PR query, public submission or full suite.

## Negative results and limits

Inlining both map operations gave an 8034-byte raise. Out-of-line operations
with a single-tag error gave 275 bytes, and an immutable error reference
gave 283. A mutable 112-byte error carrier (size model from
RE-010-node115-error-drop-copies) and separate checked sum reproduce 293.
Only tag 0xfa and its discard call are modeled here. The opaque payload
does not establish a second variant's semantics. Thirteen callee relocation
fields remain excluded from raw equality checks. Deeper helpers, panic data,
drop glue, CFI equivalence, incoming caller semantics and linked ELF identity
are outside this proof. Next check the generated map helpers against their
registered bodies in this build context.

# RE-007 #3916 · Risk leverage update placement on #115

Linux x86-64 ELF virtual addresses. Target artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and evidence baseline `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
Boat could not fast-forward (missing history object 4a0ae78878).
Local origin/main `668936e31c520e6c4940a0b963c5bbdc6ecee29a` has the same
two crates, vendor inputs and 805/851 registered count. No direct PR or
network query. This packet adds only verify.py, offline.log, rust.log,
this note and their manifest. No new text interval or gate change.

## Question and source review

Can the existing 851-byte update and its unwind information be placed
using references outside [0x44831a0,0x44834f3)? The [registered build](../RE-007-node115-risk-leverage-update/README.md)
established 799 fixed bytes with 52 relocation bytes excluded.
The [owned aggregate](../RE-007-node115-leverage-aggregate-source/README.md)
uses no_std plus alloc BTreeMap. Its lib.rs selects directional value,
divides on either side of the leverage write and saturates debit then credit.
contract.rs checks state and 12,000 reference.tsv cases from reference.py.
adversarial_115.rs checks absent keys, zero divisors, extreme size and
candidate guards. The target store at 0x4483387 precedes the second size
check. Borrow at 0x4483409 takes the report path and carry at 0x4483415
takes a distinct report path. The logical model excludes these callbacks
and physical bucket layout. Its Fault results describe invalid divisors.

Accordingly the compiler comparison uses the existing registered
src/node115-risk-leverage-update/l1, with IndexMap 2.10.0, hashbrown
0.15.4, equivalent 1.0.2 and the workspace's opaque sink. Its Pos uses
nonzero price and leverage. Both Rust implementations were tested separately.
Only the IndexMap update supplies the object excerpt.

## Observations and method

* The caller FDE at 0x12a5080 contains call 0x4476471 to the selected entry.
  The [quantity update](../RE-004-aggregate-update-115/README.md)
  at 0x4483500 independently supplies the user lookup, hash and asset probe
  in that order, both indirect slots and three location addresses.
  The separate caller supplies the missing addition location at 0x447569f,
  immediately followed by a call through the same recorder slot.
  These peer sites were selected by static inspection. The binding by
  operation across functions is an inference tested on this image.
* verify.py reads the peer instructions before reading the comparison
  window. It checks five helper FDEs, the two unique RELATIVE slots,
  and four path/line/column records. Matching file pointers and metadata
  alone leave 3 subtraction, 16 addition, 9 size and 3 bounds records.
  The peer addresses distinguish these copies.
* offline.log preserves the unlinked hex, disassembly, helper hashes,
  symbols by role and actual RELA fields. For PLT32 (4), PC32 (2) and
  GOTPCREL (9) compare little-endian signed S+A-P, using the peer callee,
  location or slot for S, object addend for A and field VA for P.
  No masking, target operand reuse or executable patching. The 46 raw
  differences fall within 13 fields. All 52 predicted bytes and 799
  fixed bytes agree. Capstone decodes 242 instructions with 33 internal
  jumps landing on instruction boundaries.
* The preceding FDE ends at 0xebc8ac, the following FDE at 0xebc8f8
  shares CIE 0xca6ed8. The compiler CIE matches all 24 bytes. The
  object's .rela.eh_frame PC32 references update_leverage with addend 0.
  Predict the CIE backlink from field VA minus shared CIE and the initial
  PC from entry minus field VA. This resolves 7 raw differences in 76
  bytes including exact unwind instructions. No unwind index claim.
* Controls flip the low bit separately at each text and FDE byte in
  memory after authentication. All 927 comparisons fail as required.
  Another real subtraction record at 0x646e398 predicts a different
  displacement despite identical metadata.

## Limits and next step

This is a peer-based placement candidate for the existing row. It does
not reproduce a complete link. In particular, the outer get_mut object
is 794 bytes versus the 205-byte target helper. The other two lookup
extents agree but their internal relocations remain separate. The sink
counts alerts in the harness. The target [recorder](../RE-001-node115-overflow-event-identity/README.md)
has its own implementation. mod.rs:77 maps by addition role to target
line 833, and the vendor path prefix differs. Location payload identity,
sink equivalence and whole-node identity remain open. Next compare the
outer lookup's inlining against the registered nested lookup build.

## Offline replay

Run at repository root. make doctor and make verify passed on the baseline.
The verifier builds in temporary work/ with two jobs, release opt-level 3,
one codegen unit and overflow checks. Tool versions appear in offline.log.
rust.log retains the test output. No captured code ran.

```sh
make doctor
make verify
p=research/work-items/RE-007-node115-part-risk-06-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" >work/r6repeat
cmp "$p/offline.log" work/r6repeat
export CARGO_TARGET_DIR=$PWD/work/r6tests CARGO_BUILD_JOBS=2
for profile in '' '--release'; do
  cargo +1.95.0 test -q --offline --locked $profile --manifest-path src/node115-leverage-aggregate/Cargo.toml -- --test-threads=1 --format=pretty
done
(cd src/node115-risk-leverage-update && cargo +1.95.0 test -q --offline --locked --release -p leverage_update_l1 -- --test-threads=1 --format=pretty)
```

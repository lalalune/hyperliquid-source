# RE-010 #3925 Vault Vec writer and field placements

Vaults, static Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source is the MIT Rust harness from RE-001-i3925-vaults-vault-rmp-serialize
with the three changes documented in RE-010-i3925-vaults-records (base
dbfef03b41 plus the Vec, states and records packets). The question is
whether the same builds reproduce both the parents and their field calls
when none of the compared functions supplies its own displacements.

## Evidence

ELF VAs. Each row represents four complete .text FDEs, with byte lengths
in the headings. The parent call is in a separate FDE. End is exclusive
at start plus length. records.json retains exact limits, masks, symbols,
call and data witnesses, candidates, unwind bytes, raw differences and
controls. All new comparisons replace the corresponding existing IDs.

| Parent call | Parent (bytes) | Leader commission (400) | Lockup (391) | Mode (500) |
|---|---|---|---|---|
| 0x221657b | 0x28b9990 (1169) | 0x293e6c0 | 0x293d950 | 0x2940df0 |
| 0x418076b | 0x44a6a20 (1165) | 0x44faf30 | 0x44f9e90 | 0x44fa3c0 |
| 0x52d7e03 | 0x4d7e5d0 (1165) | 0x4e0c400 | 0x4e0b9b0 | 0x4e0e390 |

The first parent has a separate Time call. The others reach collect_str.
The 400-byte writer uses a RIP-relative leader_commission key. The
391-byte and 500-byte writers have immediate keys. Field roles follow
the Rust derive order and the RE-001-i3925-vaults-vault-field-serializers
comparison. Upstream names and exact business types remain inferred.

## Placement experiment

1. Find the one borrowed Vault (808/816/828 B) and one owned record
   (1087/1095 B) within 8192 bytes of each parent. Decode these raw
   target functions directly. The borrowed body supplies RIP-relative
   field keys and the borrowed H160 call. Require user_states following
   leader to exclude the leader_commission prefix, which also appears in
   0x4d7ee30. The compiler's leader_commission literal must fit exactly
   between leaderuser_states and is_closed. The record supplies the
   reserve, string and time paths by distinct callee lengths.
2. Search all of .text for each remaining helper outside its compiler
   relocation slots. For the five specialized field lengths with three
   hits each, use the nearest to the parent. Of five 152-byte boolean
   writers use the nearest to user_states, checking both string and
   reserve targets. Of fourteen H160 candidates use the one closest to
   the borrowed H160 destination among those calling the owned string
   routine. Require complete FDEs, reject distance ties. These are
   empirical layout rules developed after target inspection.
3. Place only compiler-emitted four-byte PLT32 and PC32 operands by
   S + A - P with A = -4. Each unplaced body hash must reproduce its
   previous registry candidate. Before placement 6,918 raw positions
   agree, including 6,864/6,864 outside the 127 slots. After placement
   7,372/7,372 agree with no masks. Each placed sequence has one .text
   hit. The 12 windows represent five distinct object bodies. No extra
   credit for twins at the same VA or for helper comparisons.
4. Repeat prediction after zeroing every measured displacement in a
   memory copy of .text. No candidate or prediction changes. This
   checks independence from these operands even though the earlier
   record packet used parents as witnesses. It does not establish an
   independent whole-program linker layout. Reject one low-bit flip at
   every unmasked position, each +8 mask shift, each +1 destination
   change and one-byte truncation per window.

The 24-byte CIE and the linked harness FDEs match after recomputing
only the CIE back-reference and PC-relative initial location at FDE
offsets 4 and 8. No LSDA or vtable operand in these bodies. Global unwind
tables, transitive callees, other data and indirect dispatch remain open.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, rustc
1.95.0 (59807616e, LLVM 22.1.2), locked offline release ThinLTO,
opt-level 3 with overflow checks. From the repository root, first run
the build loop in RE-010-i3925-vaults-records/README.md for two fresh
builds each of bn and bni. No captured or rebuilt program execution.

```sh
d=research/work-items/RE-010-i3925-vaults-vec-placement
python3 "$d/check.py" work/bn1/out work/bn2/out work/bni1/out work/bni2/out
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Add --write to regenerate records and bytes, or --register to replace
the twelve existing entries via tools/vaults_registry_i3925.py followed
by make catalogue. The prior candidates remain available.

## Limits

26 of 30 direct helper comparisons across the parents agree outside
their own slots. The 532-byte string candidate differs at offsets 283,
287 and 288 against 0x41c6610. At 0x25e8bf0 and 0x57cf5d0 the target
is 650 bytes. The wrapper at 0x226cf70 is 172 bytes against 183.
Next isolate the string writer instruction differences. No gate change.

For those four residuals the verifier also reads existing dependency
builds. RE-002-node115-rmp-encode-link/linked-code.bin reproduces all
three string writers raw (1,832 bytes, rmp 0.8.14 versus the harness
lock's 0.8.15). RE-007-node115-dex-registry-identity-batch-5 record 14
reproduces serialize_newtype_struct at 0x226cf70 with 162/172 raw and
160/160 outside three slots. Its two collect_str calls and expected
tuple constant have the recorded destinations. These checks give no
additional vaults credit or proof that a version change alone accounts
for a mismatch.

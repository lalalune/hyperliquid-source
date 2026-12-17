# RE-010 #3920 DEX registration schema staging

Component dex-registry, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base c59f39a2a9de4910a8f8540363add4969ab8254f.

## Evidence

Change types: non-ui

Runtime logs: [offline.log](offline.log). From the repository root run
`bash research/work-items/RE-010-node115-dex-disable-precedence/creation-schema/replay.sh`.
The replay uses locked offline Cargo defaults, static ELF VAs and synthetic
inputs. The log includes the tool versions, FDEs, relocation slots, selected
bytes and the output stream SHA-256. No captured code runs.

Proof of change: The base stops at name validation and cannot compile
compare.rs. DexRegistry::prepare_registration now continues to the schema
passed in R9 at 0x446a6d6. On the existing route it resolves the owner
again and skips all creation inputs. The new route uses the prior
[metadata checks](../creation-names/README.md). The caller at 0x2c46bb4
pairs exchange +0x3ac0 and +0x7c0. In 0x4469de0 their lengths must agree
at 0x446a3fc or 0x446a50f builds "unexpected" with status 0xf0. The
equal count becomes RDX, collateral RCX. The logical slots model the
clearinghouse length. The independent perp count allows malformed pairs.

The caller saves RCX (owner) at +0x28 and copies its twenty bytes to
+0x9c, i.e. creation argument +0x6c. Its first 16 and last 4 bytes reach
schema +0x70. Argument +0x38 controls the branch at 0x446a442. When set,
the +0x39 address reaches the action 9 entry via 0x3cc80a0, 0x3f195e0,
0x3901520. The resulting collection goes to schema +0x50, and +0x84
and +0x85 retain the option and address separately. The assignment of
names, caps, owner, updater and absent fee recipient follows the reader
offsets in writer 0x2bc17c0 and the
[action mapping](../../dex-registry-sub-deployers-115/README.md).
Only valid Rust string and option representations are modeled.

Test results: Eight tests pass in each profile. The static oracle decodes
store offsets and checks writer displacements, then compares 1024 compact
schema outputs and 3072 mismatches of vector lengths. It uses the
established compact encoding for fixed names and action 9. Reversing
the branch changes 4096 outcomes, replacing the key changes 768 and
shifting the owner by one changes 1024.

## Limits

This is a semantic projection. No compiled placement, helper internals,
allocator, unwind, full clearinghouse or acceptance gate claimed.
Next trace the staged asset step and pair commit at 0x2c46dc7 and 0x2c46e1a.

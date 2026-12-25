# RE-009 #3923: derived Clone of ValidatorL1UpdateReferenceOracleAction (0x3bccc80, 0x5152900, 0x5ad0d90)

- Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Claim: three complete .eh_frame FDEs of 674 B each (2,022 B, 1,819 raw-equal, 19 relocation fields each) equal a
  rustc 1.95.0 rebuild of a derived Clone in every byte outside their relocation fields. All three extents were
  unregistered (checked against origin/main before registration). Component action-wire (first party: action payload).
- Static ELF reads and an offline build only; the node was not executed.

## Observations (offline.log)

- Each window is called once, from an Action::clone body: 0x3bccc80 from 0x3d17fc0 (5,039 B), 0x5152900 from
  0x51f5970 (4,942 B), 0x5ad0d90 from 0x5b3ea20 (4,898 B; registered as Action::clone by RE-005-i3912-action-clone).
- Building RE-005-i3912-action-clone shows that the Action::clone arm at 0x5b3f25b calls
  ValidatorL1UpdateReferenceOracleAction::clone (relocation at body offset 0x83c); that harness compiles it to a
  680-B body that matches none of the three (local probe, not part of this log).
- Layout read from the code: two ring-or-tree maps at +0x00 and +0x20 (cap niche i64::MIN selects the BTreeMap form,
  which calls clone_subtree with root and height and panics on a missing root; the ring form calls VecDeque clone),
  then two Option<String> at +0x40 and +0x58 (niche i64::MIN, byte copy with alignment 1). Unwinding drops the
  cloned map(s) with one drop_in_place callee.
- verify.py: within each copy the same compiled symbol reaches the same callee, and the callees differ between
  copies (0x391c040 / 0x5237560 clone_subtree, 1,619 B; 0x4583360 / 0x5842570 VecDeque clone; drops 0x3d02cf0,
  0x51bcba0, 0x5b18db0). The unwind path calls _Unwind_Resume through the PLT. None of these callees is rebuilt here.

## Rebuild

harness/ is an MIT cdylib copied from RE-010-i3924-vote-row-clone: the ring-or-tree map W is in a second crate
(harness/l1); the payload types follow the RE-005-i3912-action-clone model (UnvalidatedCollection, DecimalString,
ScalarUpdates). keep() calls the clone directly twice. Build: cargo +1.95.0 rustc --release --offline --locked --lib
-- -Csave-temps -Csymbol-mangling-version=v0 (thin LTO, overflow checks, 16 codegen units, CARGO_INCREMENTAL=0).

What decided the shape (variant.py, logged):

- Taking the clone as a fn pointer gives 677 B: the extra bytes are a final mov rax, rbx (sret pointer returned).
  In #115 the clone is reached only by direct calls; the direct-call build gives 674 B and matches.
- Defining W in the same crate also gives the matching 674-B body, so the crate split does not decide it here.

## Commands

- python3 research/work-items/RE-009-i3923-action-wire-oracle-update-clone-115/verify.py --self-test (replay + controls)
- python3 research/work-items/RE-009-i3923-action-wire-oracle-update-clone-115/verify.py --rebuild (fresh build equals bodies.bin)
- python3 research/work-items/RE-009-i3923-action-wire-oracle-update-clone-115/variant.py (negative variants)
- python3 research/work-items/RE-009-i3923-action-wire-oracle-update-clone-115/callers.py (call sites)
- python3 tools/run_tests.py --only tests/test_action_wire_oracle_update_clone_115.py

## Unknowns

- Field names come from the RE-005 action model; the map key and value types (String, String) follow that model and
  are not proven here: the code depends only on sizes and niches, and the element clones are out of line.
- The callees (clone_subtree, VecDeque clone, map drop) of the three copies are not rebuilt here.

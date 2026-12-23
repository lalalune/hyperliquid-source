# RE-009 #3923: derived Clone of Action, MultiSigAction, RegisterAsset and UnvalidatedReferenceOracleConfigChange, direct-call instances

- Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Claim: ten complete .eh_frame FDEs (7,483 B, 7,070 raw-equal) equal a rustc 1.95.0 rebuild of derived Clone impls in
  every byte outside their relocation fields. Component action-wire (action payload types of the
  RE-005-i3912-action-clone model, first party).
- Registered here: 3 windows, 5,879 B (0x3d17fc0, 0x3d1d060, 0x51f9680), unregistered on origin/main before.
  Already registered: the seven RegisterAsset and UnvalidatedReferenceOracleConfigChange copies are in
  research/byte-windows.json as node115-upper-twin-* (masked twins of 0x2cdc020 and its sibling, source bytes from
  RE-010-i3919-exchange-relocations-wave1/placed.bin, component exchange). This packet does not re-register them;
  it records the compiled-from-source bodies for them, which may replace those entries in a follow-up.
- Static ELF reads and an offline build only; the node was not executed.

| window | bytes | raw-equal | type |
|---|---|---|---|
| 0x3d17fc0 | 5,039 | 4,869 | Action::clone (92-entry jump table, checked) |
| 0x3d1d060, 0x51f9680 | 420 each | 380 each | MultiSigAction::clone |
| 0x3d262b0, 0x510ccd0, 0x52064d0, 0x542fe50 | 272 each | 240, 240, 240, 241 | RegisterAsset::clone |
| 0x4fce190, 0x5132ed0, 0x532ee90 | 172 each | 160 each | UnvalidatedReferenceOracleConfigChange::clone |

## Observations (offline.log)

- callers.py: MultiSigAction::clone 0x3d1d060 is called from Action::clone 0x3d17fc0 and calls it back (the inner
  action); 0x51f9680 is the same pair in the 0x51f5970 Action::clone (4,942 B, not rebuilt here). RegisterAsset and
  UnvalidatedReferenceOracleConfigChange clones are called from the VoteGlobalAction::clone bodies 0x5102db0,
  0x5203f60, 0x542ddb0 (4,647 B, registered elsewhere) and, for RegisterAsset, 0x3d21090 (4,652 B, not matched).
  Action::clone 0x3d17fc0 is called from 0x3becda0 and from 0x3d1d060.
- The RE-005-i3912-action-clone harness takes every clone by address (traits::<T>() stores fn pointers) and so builds
  the 4,898-B Action::clone of 0x5b3ea20 and a 430-B MultiSigAction::clone (0x5b54bc0). The node also holds
  instances reached only by direct calls: with direct calls the same model gives the bodies above.
- variant.py: the same harness with the clones taken as fn pointers gives 5,042 B and 423 B, matching none of the
  windows here (the extra bytes include the final mov of the sret pointer into rax).
- Copies of one shape (RegisterAsset x4, UnvalidatedReferenceOracleConfigChange x3, MultiSigAction x2) share one
  compiled body; their callees differ per copy and verify.py records the callee each relocation reaches (within one
  copy, one compiled symbol reaches one address; GOT slots are the same in every copy).

## Rebuild

harness/ is an MIT cdylib (crate msc) depending on RE-005-i3912-action-clone/harness/action_traits_crate, with the
same vendored patch table. keep_multi_sig and keep_action call each clone directly twice. Build: cargo +1.95.0 rustc
--release --offline --locked --lib -- -Csave-temps -Csymbol-mangling-version=v0 (thin LTO, overflow checks, 16 codegen
units). verify.py is the RE-009-i3923-action-wire-oracle-update-clone-115 replay with a jump-table check: a .rodata
operand whose object bytes are relocated (zero) must be a table of 4-byte table-relative entries that land inside the
same FDE; the number of leading such entries (92 for Action::clone) is recorded and checked.

## Commands

- python3 research/work-items/RE-009-i3923-action-wire-multisig-clone-115/verify.py --self-test (replay + controls)
- python3 research/work-items/RE-009-i3923-action-wire-multisig-clone-115/verify.py --rebuild (fresh build equals bodies.bin)
- python3 research/work-items/RE-009-i3923-action-wire-multisig-clone-115/variant.py (fn-pointer variant)
- python3 research/work-items/RE-009-i3923-action-wire-multisig-clone-115/callers.py (call sites)
- python3 tools/run_tests.py --only tests/test_action_wire_multisig_clone_115.py

## Unknowns

- Type and field names are those of the RE-005 model; the match fixes layout, copy order and the arm structure, not names.
- Seven callees are not rebuilt here (listed at the end of the verify.py output), among them VoteGlobalAction::clone
  0x3d21090 and CValidatorAction::clone 0x3d1f0b0, whose bodies this model does not reproduce.
- Why #115 holds both address-taken and direct-only instances of Action::clone is not known.

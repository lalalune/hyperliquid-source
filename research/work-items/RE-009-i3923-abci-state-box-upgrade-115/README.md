# RE-009 #3923: abci boxed state upgrade (0x3c13610)

- Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Claim: the complete .eh_frame FDE 0x3c13610..0x3c136ed (221 B, 186 raw-equal) equals a rustc 1.95.0 rebuild in
  every byte outside its relocation fields. The rebuild uses layout stand-ins (below), so the match fixes the code
  shape (argument passing, allocation sizes, unwinding), not the type names. Unregistered on origin/main before.
  Component abci (its registered caller 0x3c13520 is abci_state_load_and_init).
- Static ELF reads and an offline build only; the node was not executed.

## Observations (offline.log)

- The function receives a boxed 0x27a8-byte value and two more arguments, calls 0x3c2e860 through the GOT with an
  0x42c8-byte return slot, the box pointer and the two arguments unchanged, moves the result into a new 0x42c8-byte
  allocation, frees the old box (size 0x27a8, no drop of its contents) and returns the new box. If the allocation
  fails, the cleanup path drops the result with 0x3d14c80 (3,627 B) and frees the old box; a nested cleanup ends
  in panic_in_cleanup.
- refs.py: no direct call reaches 0x3c13610; it is read from GOT slot 0x64e73a0 (R_X86_64_RELATIVE) by calls in
  0x3c13520 (233 B), 0x2adce40, 0x2cc1120 and 0x56467d0.

## Rebuild

harness/ is an MIT cdylib (crate upg) with a second crate l2 that holds the stand-in types and the out-of-line
conversion: A = [u64; 0x27a8 / 8]; B = { Vec<String>, Option<Box<dyn Any>>, [u64; ..] } (0x42c8 B, its drop can
unwind); X, Y = 32- and 48-byte structs with a String, passed by value. up(a: Box<A>, x, y) = Box::new(l2::upgrade(&a,
x, y)). Build: cargo +1.95.0 rustc --release --offline --locked --lib -- -Csave-temps -Csymbol-mangling-version=v0
(thin LTO, overflow checks, 16 codegen units).

What decided the shape (variant.py, logged):

- Passing the old value by value (upgrade(*a, ..)) copies it to the stack first: 296 B, no match. #115 passes the
  box pointer, so the conversion takes the old value by reference.
- A new value whose drop cannot unwind drops the nested panic_in_cleanup pad: 215 B, no match.

## Commands

- python3 research/work-items/RE-009-i3923-abci-state-box-upgrade-115/verify.py --self-test (replay + controls)
- python3 research/work-items/RE-009-i3923-abci-state-box-upgrade-115/verify.py --rebuild (fresh build equals bodies.bin)
- python3 research/work-items/RE-009-i3923-abci-state-box-upgrade-115/variant.py (negative variants)
- python3 research/work-items/RE-009-i3923-abci-state-box-upgrade-115/refs.py (GOT slot and its readers)
- python3 tools/run_tests.py --only tests/test_abci_state_box_upgrade_115.py

## Unknowns

- The real types of the old and new values, of the two forwarded arguments and of the conversion 0x3c2e860 are not
  recovered; the names in the harness are stand-ins. 0x3c2e860 and the drop 0x3d14c80 are not rebuilt here.

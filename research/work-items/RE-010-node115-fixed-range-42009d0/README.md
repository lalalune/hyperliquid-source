RE-010 #3924: fixed-address range predicate at 0x42009d0 (126 B, relocation-qualified)

Result: the complete #115 FDE 0x42009d0..0x4200a4e equals the rustc 1.95.0 object body of
fixed_range::is_fixed_system_address outside one declared relocation field (4 bytes). 122 of
126 bytes are raw-equal; the 4 unequal bytes are exactly the GOT displacement of the load of
keys::address (offline.log). The destination is decoded from the target and checked to be the
RELATIVE slot 0x64e7140 -> 0x4200a50, never written into the committed body (rebuilt-a.hex is
the unplaced object body).

Sources: src/action-dispatch/src/checks/keys.rs is the existing 30-address enumeration
already matched at 0x4200a50 by RE-010-node115-special-addresses (unchanged; built as its own
rlib with the same flags). lookup.rs and fixed_range.rs in this packet are new; they import
super::keys like special.rs, so they can move into the checks module unchanged (not done here
because other packets pin the digest of checks.rs). main.rs roots the predicate.

Observations (node bytes, offline.log):
- 0x42009d0 loads keys::address through GOT slot 0x64e7140, calls it for i = 0..30 with an
  on-stack 20-byte out buffer, and compares all 20 bytes to *user (SSE). On a hit it keeps
  i (dec r15b), otherwise 30, then returns (x - 6) < 21, i.e. true for indices 6..=26: the
  21 low keys 0x0800, 0x0813, 0x0801..0x0812, 0x0814 of the enumeration.
- No direct call or jump reaches 0x42009d0. Its only GOT slot is 0x64e6b00 (RELATIVE), called
  indirectly (ff 15, rip-relative) at 0x28ce4cd, 0x538da56 and 0x5398876 (verify.py checks all
  three and that no other RELATIVE slot holds 0x42009d0).

Inferences (model, not proven names):
- The source is a reverse lookup Option<Known> (None = 30 in the niche) used as the scrutinee of
  a matches! over the 21 variants; the names lookup::known and is_fixed_system_address are
  placeholders. Attribution to action-dispatch follows the FDE-neighbour inference of the
  residual ledger and the shared enumeration; the callers are not attributed here.
- With rustc 1.95.0, calling lookup::known (let-bound or as scrutinee) or writing the find
  inline as the scrutinee all give the target bytes. Binding the inline find with let first
  folds the test into the loop exit (122 B): this is the negative control.

Negative control: verify.py --negative (let-bound inline find) is not relocation-qualified.

Not credited: keys::address (0x4200a50) is an already-registered window. The three callers
are not compared.

Reproduce: python3 research/work-items/RE-010-node115-fixed-range-42009d0/verify.py (needs rustc +1.95.0 with the
x86_64-unknown-linux-gnu target, capstone and the #115 node artifact). --write regenerates
records.json and rebuilt-a.hex. Test: tests/test_action_dispatch_fixed_range_115.py.

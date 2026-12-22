# Four-field UserState sequence reader

RE-001 #3929, Linux x86-64 node #115. The previous
[control](../RE-001-node115-l1-history-asset/control.json) matched the
instructions but emitted a 37-byte description containing VaultUserState.
Retain that rejection. Starting from the same locked fixture, change the
local Rust identifiers VaultUserState and VaultOwnership to UserState and
Ownership in a scratch copy of trackers.rs. Field aliases and order stay
fixed. A wire rename alone left the 37-byte description intact.

The parent at 0x4973dc0 calls 0x47d4cd0 at offset 3359. Four LEAs starting
at 0x4975210 address v, o, n and l within the consecutive keys onvl at
0x90e59e. The sequence visits ownership, net ledger change, vault entry
time and last deposit time. Its last two calls share 0x4e36a50. This
supports the fixture's layout without identifying the business rules or
proving that the original Rust identifiers were unique.

At offsets 40, 273, 397 and 525 the object points to a slice containing
“struct UserState with 4 elements”. Resolve its inner absolute relocation
including the nonzero string pool addend, then compare all 32 bytes via
0x64979b8. Offset 107 references a separate table at 0x649abd8. Its
slot +24 points to 0x4d9c3d0, whose formatter loads “struct Ownership”
at 0x452120. These checks distinguish the old control even though a
relocation mask alone cannot. The rebuild checks all 19 operands, helper
comparisons and unwind rows. Only the 647-byte reader is registered.
576 bytes match raw and 571/571 outside relocation fields. The fast replay
flips one bit at each byte. Each change either breaks the comparison or
changes a resolved destination. No captured instructions are executed.

From repository root with the pinned ELF and FDE index, Python with
Capstone and pyelftools, rustc 1.95.0 and the Linux x86-64 target:

```sh
p=research/work-items/RE-001-i3929-user-state-reader
python3 "$p/rebuild.py"
python3 "$p/verify.py"
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

The compiler replay requires the vendored dependencies. The fast replay
checks archived output, linked operands, caller and registry independently
of Cargo. To regenerate, run rebuild.py --emit then verify.py --emit.

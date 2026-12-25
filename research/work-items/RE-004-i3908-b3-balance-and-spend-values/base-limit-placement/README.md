# RE-004 #3908 · Resolve the spot base-balance limit

Assets, Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference `dce1eed8251f8d7817319b586c33f21d7c46dd80`. Static comparison
of the existing MIT b3 account.rs function under observed layout.

## Reproduce

From the repository root on Linux x86-64 run
`bash research/work-items/RE-004-i3908-b3-balance-and-spend-values/base-limit-placement/check.sh`.
This checks the parent Rust/lockfile manifest and the shared b9 placement
reader. The latter now accepts the observed Once path when validating
the extra source record. Replaying b9 reproduced its original log exactly.
The two offline rustc 1.95.0 ThinLTO target directories are separate.
See result.log for tool versions, object hashes, raw bytes and controls.

## Evidence

At ELF VA [0x3c0f570,0x3c0f662), zero R8D skips even the spot index
check. Otherwise the first token from the 32-byte pair selects the scale.
The lookup at +0x370 precedes eager default initialization even for a hit.
After the conditional move at 0x3c0f5c6, the pair totals call supplies
the first word to the conversion via slot 0x64e4ef0. The unsigned setae
at 0x3c0f5f4 includes equality with the limit.

Independently decode FDE 0x22e5090 for user lookup, totals, default
storage, Once state, vtable, caller location and Once dispatch. The two
+76 PC32 addends address the state 80 bytes into the default with the
four-byte next-IP adjustment. Its initializer resolves to 0x3d25c00.
The vtable methods resolve to 0x3ced300 and 0x3c4c590. Validate both source
paths through object relocations and target RELATIVE records. Use the
capped order at 0x449bd50 for the conversion to 0x434f580 and the spot
gate for the index panic. All addresses are VAs. Apply S+A-P at the
12 compiler fields only, before reading the target function for equality.

## Results and limitations

196/242 raw before placement, 242/242 after, zero masks. All 242 one-byte
mutations and twelve +8 destination errors fail equality. Upgrade candidate
node115-fp-i3908-b3-assets-3c0f570 (+46 raw, unchanged extent).
Helper roles are inferred from callers. This compares no helper bodies
against new Rust and gives no runtime, whole-link or component gate credit.
The harness uses local boundaries for totals and conversion. Next replace
those boundaries in an offline integration test and check truncation at
the first whole size unit against the scale implementation.

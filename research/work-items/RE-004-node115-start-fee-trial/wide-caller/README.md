# RE-004 #3913 · Alternate fee-trial caller layout

Fees, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `d2fce813225f42e06457e2f894da9071655bb8e8`. Static only.

## Evidence

Change types: non-ui

Proof of change: The MIT RE-010-node115-fee-trial-sub-account probe previously
covered the compact layout. Rebinding its four calls at ELF VA
`0x5133510..0x5133697` still misses 16 bytes. Moving the post-clock fields
by 0xb70 in the Rust layout reproduces all 391 bytes after binding.
The converse control fails at exactly the same offsets on the compact
`0x51336a0..0x5133827` FDE. Only the first interval is proposed for registration.

Test results: Two identical object extractions per layout with rustc 1.95.0,
ThinLTO. Each has 375/391 raw equal, 375/375 outside four 4-byte relocation
fields at decimal offsets 105, 121, 232, 281. Full placed text, CIE and CFI
agree, no LSDA. Each changed addend is rejected. See 5133510.hex for the
unlinked body at offset zero. The JSON line in offline.log includes the
object operands, hashes and comparison.

Runtime logs: offline.log includes both raw target bodies, calls and controls.
No captured code executed.

## Reproduce

From repository root with Python 3, Capstone 5.0.7, and rustc 1.95.0 installed.

```sh
p=research/work-items/RE-004-node115-start-fee-trial/wide-caller
mkdir -p work
python3 -B "$p/verify.py" > work/wide-trial.log
cmp work/wide-trial.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The replay checks the existing MIT probe digest, omits the unused global
allocator and builds temporary Rust sources with the logged flags. It uses
the existing RE-010 object and unwind readers. No target bytes enter rustc.

## Interpretation and limits

Mode 3 at state +0x170a selects 0x91 before reverse membership at +0x4810
selects 0xea. Empty and singleton paths bypass the hash and index calls
(0x4717440, 0x3ed25b0). The 20-byte singleton key begins at entry +8.
The lookup at 0x51335f7 receives state +0x47c8 and a key copy. Its return
in rax becomes r9 at 0x5133624. The trial call at 0x5133627 uses tracker
+0x1348, the original key, a 12-byte copy from +0x60 and the action.
Slot 0x64e50b8 resolves to 0x3c18390. Word 0x1a2 selects tag 14, otherwise
112 bytes are copied and tag 15 is returned.

Names and padding are inferred. The field shift applies only to observed
accesses. The existing probe uses helper stand-ins. Binding their destinations
does not compare their bodies or prove runtime equivalence. No gate requested.
Next compare the child-row lookup at 0x4716880 including its bounds branch.

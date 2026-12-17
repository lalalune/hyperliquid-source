# RE-010 #3924: preparation exceptional ownership in three dispatch copies

Component: action-dispatch. Sole target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source/reference baseline: `b2ebe0cd1d76501f989f9c9251794657670d54b6`.
New checker and documentation are independently authored MIT. All addresses
are original linked ELF VAs; ranges are half-open. No gate changes.

## Question and overlap

The existing [parser-error ownership packet](../RE-010-i3924-action-dispatch-ownership-parser-error-edges/README.md)
identified a callback outside normal CFG reachability but expressly left its
LSDA reachability open. The guard-cone packet connects these preparations to
central/timed/recording arm 75. Transfer-handler work also identifies shared
central callers; none of these facts are newly claimed. The previous worker
commit `d80be21ce7cb4b02ebdd9bad03eeccbe2e6f56fc` (absent from this main
snapshot) addresses typed parser errors and leaves exceptional paths open.
It was inspected through git without restoring or changing its evidence.
Existing system-bole-layout and action-recovery-collector unwind work concerns
other functions. Searches for these preparations and landing pads found no
prior preparation LSDA proof. The catalogue describes agent-created splits;
seed-candidates has no inferred address seeds.

This packet resolves the missing exception edges for the complete three
preparation FDEs. It does not recover a new handler or repeat parser grammar.

## Evidence

| Preparation FDE | LSDA | Cleanup landing | Second-failure landing |
| --- | --- | --- | --- |
| 0x2c36330..0x2c36762 | 0x26e648 | 0x2c3673a | 0x2c3675c |
| 0x557cfa0..0x557d3d2 | 0x3b2048 | 0x557d3aa | 0x557d3cc |
| 0x557d3e0..0x557d812 | 0x3b207c | 0x557d7ea | 0x557d80c |

Each FDE is 1074 bytes. The three 52-byte LSDA records are byte-identical,
including their four final zero bytes. Their call-site encoding is ULEB128,
LPStart is omitted (function start), and the type encoding is 0x9b.
The call-site table has seven rows, offsets relative to each function:

| Protected PC interval | Landing offset | Action |
| --- | --- | --- |
| +0x38..+0xb5 | +0x40a | 0 |
| +0xb5..+0x143 | none | 0 |
| +0x143..+0x20f | +0x40a | 0 |
| +0x20f..+0x3fa | none | 0 |
| +0x3fa..+0x408 | +0x40a | 0 |
| +0x421..+0x424 | +0x42c | 1 |
| +0x424..+0x432 | none | 0 |

Nine call instructions per copy map to cleanup +0x40a: offsets +0x3d,
+0x52, +0x9e, +0xb3, +0x153, +0x180, +0x1c8, +0x209 and +0x402.
Thus the two parser calls **and their two error-object cleanup calls** share
the same preparation callback cleanup. Helper calls at +0x153/+0x180/
+0x1c8/+0x209 and the allocation-failure call at +0x402 also have that edge.
These are static unwind registrations, not proof that each callee can throw.
The allocation/copy calls at +0x2e2/+0x2ff have no local landing pad.
All fourteen call instructions per copy are recorded, including unprotected
calls; register-indirect callees remain explicitly unresolved.

At +0x40a the exception object in RAX is saved in R14. RBX retains the fourth
argument from RCX. A null first word skips its callback; otherwise +0x421 calls
`[argument.table+0x20]` with RDI=argument+0x18, RSI=[argument+8] and
RDX=[argument+0x10]. Both paths pass the saved exception to `_Unwind_Resume`.
The resume name is independently resolved through the actual PLT jump,
slot 0x64ee178 and `.rela.plt` dynamic symbol, not an assumed address label.

Only the three-byte callback call is covered by the second-failure row. Its
exclusive return PC +0x424 belongs to the following unprotected row. The
second landing calls slot 0x64df4c0, RELATIVE destination 0x1680cab (previously
identified core cleanup-panic helper). Action 1 decodes to signed filter -1,
next-action 0, with a zero exception-specification terminator at type-base
+0x30. The observed call establishes the second-failure destination; this
packet does not reconstruct the personality's interpretation of all filters.

The normal error callback tail jump +0x123 has no local cleanup landing. Its
stack restoration precedes the jump in the previous packet. It must not be
modeled as a protected call that loops back into preparation cleanup. Neither
landing pad is reachable from entry by ordinary local branches. The cleanup
pad cannot normally fall through into the second pad: `_Unwind_Resume` is
modeled as non-returning. Exceptional callback failure supplies the missing
edge. These are two cleanup blocks inside each preparation FDE, not independent
action handlers or extra function starts.

`observations.json` preserves all seven rows, complete LSDA bytes, original
file offsets, FDE/CIE addresses, body hashes, call bytes and resolved relative
slots, selected landing-pad instructions and PLT evidence. Every byte of each
FDE decodes and all internal direct branches land on instruction starts.
Analysis is complete for these local ranges, not for their callee closure.

## Reproduce and controls

From repository root, with no required arguments:

```sh
python3 research/work-items/RE-010-i3924-action-dispatch-ownership-preparation-unwind/replay.py
(cd research/work-items/RE-010-i3924-action-dispatch-ownership-preparation-unwind && sha256sum -c MANIFEST.sha256)
make -j2 doctor verify
make -j2 reproduce
git diff --check
```

Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33 on Linux x86-64.
Replay uses the repository FDE decoder, independently parses this bounded LSDA
encoding, and checks instruction-level ownership against the ELF. No network,
source build, emulator or target execution. `--record` explicitly regenerates
the compact observations; ordinary replay compares them unchanged.

1,423 negative controls reject all 52 truncation boundaries and all 416
single-bit LSDA mutations per copy, shortened FDE ends, altered null branches,
callback slots, saved-exception restoration, resume targets, panic slots and
one altered panic relocation. Final-zero padding checks preserve record
identity; they do not imply those bits affect behavior. 3,225 PC lookups check
half-open boundaries across all rows and gaps, including the callback's return
PC. Positive target checks pass again after mutations are restored.

## Results and limitations

New proof: 27 registered exceptional call edges into three preparation cleanup
blocks, and three cleanup-failure edges into their second pads. The denominator
is these three FDEs only. No reconstructed text bytes or full identity credit.
No Rust implementation/comparison was attempted: this is the previously missing
metadata-to-CFG ownership proof, not a new function recovery. No relocation
normalization or instruction masking is used. Exact checks are in offline.log;
full suite/catalogue checks remain assigned to the coordinator.

Assumptions: SysV callee-saved registers, standard Itanium LSDA call-site PC
semantics, exception in RAX, and non-returning `_Unwind_Resume`. FDE association
is parsed from `.eh_frame`; complete CFA instruction and personality identity
are not compared here. The callback's producer/type/target set, downstream
unwinding, actual runtime throwability, caller-owned cleanup after the normal
tail jump and whole-component identity remain open. Next: trace the fourth
argument's producers to resolve its +0x20 callback without treating an LSDA
landing as a function boundary.

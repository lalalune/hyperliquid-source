# RE-010 #3919 | What does the +0x38 OutcomeDeploy guard reject?

Exchange, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference b53db69f92562196c9b83e1b3ff6e177e51a9556. Two complete validators.
No gate requested.

## Evidence

The [namespace packet](../RE-001-node115-outcome-template-namespace/README.md)
establishes the inlined checks on outer and child names. It leaves the
intervening call in raw arm 1 opaque and tentatively calls it a description
validator. Its callee checks the **same 100-byte limit and reserved name
prefix**. It returns the name-specific diagnostic. A fallback name is
consistent with the two name/description pairs in
[RegisterTokensAndQuestionArgs](../../../src/node115-alt-trading-action-deserialize/src/outcome.rs).
The field label and original Rust type remain inferences.

ELF VAs with exclusive ends. A scan of .text for E8/E9 to the leaf and
FF15/FF25 to the slot finds these FF15 sites. All use the RELATIVE at
0x64e7db0 with addend 0x3675d70. The twelve bytes before each call save
RCX, pass RCX+0x38 in RSI and RSP+0x10 in RDI. The following comparison
accepts only tag 0x1a2. Other indirect calls remain possible.

| Containing FDE | Call |
|---|---|
| 0x2c59960..0x2c5bac0 | 0x2c5a4e1 |
| 0x55cfe90..0x55d1ff0 | 0x55d0a11 |
| 0x55d1ff0..0x55d4150 | 0x55d2b71 |

In 0x3675d70..0x3675dca the length at RSI+16 is compared with 101.
At length 101 or more, even for a reserved name, 0x3675d7d returns
0x158 with the input descriptor pointer at output +8. Lengths 0..8
return 0x1a2 without loading the string data. For lengths 9..100 the
two XORs and OR test the first eight bytes against `template` and
byte eight against 0x3a. Thus `template` passes, `Template:` passes,
and `template:` with or without a suffix fails. The failure at
0x3675db1 returns 0x191, a static pointer at +8 and length 42 at +16.
No allocator, helper or vtable call occurs in this leaf.

## Implementation and comparison

The independent MIT probe uses a borrowed String, a layout surrogate
for the shared error, and a short check followed by starts_with.
Only the written fields are established here. The 112-byte carrier is
a modeling choice. The default LLVM layout produced a different 90-byte
body. Disabling probability-driven block placement reproduces the
length-error fallthrough. The probe flags do not identify node build flags.

Two clean objects give identical STT_FUNC contents, operand, literal,
CIE and FDE. Raw 86/90 and 86/86 outside one four-byte R_X86_64_PC32
operand at +73. Searching for the complete object string in the ELF
gives a unique occurrence in .rodata at 0x79d2e2. Encoding its VA
minus the field VA minus four matches 90/90. The search uses the
compiled string independently of the instruction displacement. No
other same-size FDE matches outside that field. The callers receive
no credit. The 24-byte zR CIE is exact. After placing the CIE distance
and initial PC, the 16 bytes after the FDE length agree. Four extra
DW_CFA_nop bytes make the object FDE 24 bytes versus 20. No LSDA.

Changing the maximum to 99 changes only +10, making length 100 fail.
Changing the separator to a semicolon changes only +53 and changes
the result for the exact nine-byte prefix. The verifier rejects all
720 individual text bit flips and a one-byte error in the string VA.
census.json retains the target, operands, caller contexts, frames and
negative builds. bodies.bin holds unplaced object code.

## Owned pair at 0x3675dd0..0x3675e89

The second validator takes two owned Strings. It checks byte counts
without a reserved prefix comparison. At 0x3675df2 the first length
at +16 is compared with 101. Only lengths 0..100 reach the load at
0x3675e1b of the second length at +40, compared against 3001. Success
moves both descriptors to result +8 and +32 and sets tag 0x1a2. On a
failed comparison, tag 0x158 accompanies the first failing length at
result +24. For example, lengths (101, 3001) report 101, (100, 3001)
report 3001 and (100, 3000) pass. On failure the rejected allocation
is released first, then the other allocation. Zero capacities skip
the corresponding frees. These are static branch consequences.

The FF15 scan finds nine calls through 0x64e7dc8, including 0x2c5aef8
inside the first dispatcher. In 0x2c5fa80..0x2c607db the E8 at
0x2c5ff6e targets 0x2b931d0 and the call at 0x2c5ff80 takes the
result at RSP+0x120. This supports the pair interpretation. All sites,
containing ranges and contexts are in census.json. The first-stage
field identity is still an inference.

owned.rs uses an explicit intermediate enum and destructures the pair
before either check. The uninitialized part of Excess models unwritten
payload space. A Result carrying the full error on each string produced
185 bytes with 18 differing bytes outside relocations, storing the tag
before the length. The selected probe has 173/185 raw and 173/173
outside GOTPCREL fields at +49, +109 and +137. Each targets
_rjem_sdallocx with addend -4. Binding to the unique slot 0x64df4a0
with RELATIVE destination 0x635de30 reproduces 185/185. This uses the
[collector release binding](../RE-010-i3919-exchange-collector-frames/README.md).
The allocator body remains external. There are no vtable operands.
Two builds agree, the placed 60-byte FDE and 24-byte CIE agree in full,
and there is no LSDA or second normalized FDE. All 1,480 bit changes
fail. Lowering the limits independently by one changes only +37 and
+82 respectively. The [pair clone packet](../RE-010-i3919-exchange-outcome-clone/README.md)
resolves the caller's copy with wrapped Strings.
A ThinLTO clone trial reached 217 bytes but differed at 28 positions
outside relocations, including the order of the two output stores.

## Reproduce

From the repository root on Linux x86-64 with Python 3, pyelftools
0.33, rustc 1.95.0 (59807616e), LLVM 22.1.2. Static analysis only.
Both probes compile to objects without linking or execution. The
verifier resolves the relative allocator module path in the temporary
build directory. It reuses the MIT collector probe. The second build
omits the LLVM block placement option.

```sh
p=research/work-items/RE-010-i3919-exchange-template-guard
objdump -d -Mintel --start-address=0x3675d70 --stop-address=0x3675dca artifacts/node/115/hl-node
rustc +1.95.0 --crate-type=cdylib --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Cllvm-args=-disable-block-placement --emit=obj "$p/probe.rs" -o work/guard.o
rustc +1.95.0 --crate-type=cdylib --edition=2024 -Copt-level=3 -Coverflow-checks=yes --emit=obj "$p/owned.rs" -o work/owned.o
python3 "$p/census.py" >work/guard.log
cmp "$p/offline.log" work/guard.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Next trace the accepted pair to its stored outcome.
Full deployment and the remaining handlers stay open.

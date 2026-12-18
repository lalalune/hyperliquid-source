# RE-004 #3908 · Error cleanup in both spot deployment guards

Assets caller dependency, Linux x86-64 node #115 only. Static analysis of
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VAs. Repository inputs at d2ff5b99dd. No gate requested.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, GNU ar, Python,
pyelftools and Capstone (versions in [offline.log](offline.log))

```sh
p=research/work-items/RE-004-deploy-drop-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
objdump -d -Mintel --start-address=0x50f0280 --stop-address=0x50f0573 artifacts/node/115/hl-node
```

The initial run used `--write`. The verifier uses the vendored manifest,
lock and MIT tag model from [the vaults drop packet](../RE-001-i3925-vaults-error-drop/README.md)
and its RE-010 ELF readers. It moves V34 into a separate module, preserving
its fields, and builds [probe.rs](probe.rs) in a temporary directory under
work with a fresh Cargo home. ThinLTO, 16 codegen units, checked overflow,
opt-level 3, CFLAGS=-g0, four jobs. Rebuild the probe after cleaning its
package, compare all extracted records, run the Rust layout and replacement
test, then build the negative control. No execution of the captured ELF.

## Observations

At +0x336 in both 897-byte FDEs 0x55cd180 and 0x55cd510 the cleanup compares
the u16 at rsp+240 with 418. Equality skips the drop. Otherwise calls
0x55cd4ca and 0x55cd85a pass that address to 0x50f0280. See also the
[deployment guard comparison](../RE-004-deploy-pair-115/README.md).

| FDE (exclusive end) | Raw equal | Equal outside RELA | Role in the model |
| --- | ---: | ---: | --- |
| 0x50f0280..0x50f0573 | 703/755 | 691/691 | shared error |
| 0x50f0580..0x50f064e | 186/206 | 186/186 | I/O error |
| 0x50f1f40..0x50f2022 | 210/226 | 210/210 | nested enum T |
| 0x50f0ad0..0x50f0b1a | 66/74 | 66/66 | V34 |

[bodies.bin](bodies.bin) holds unmodified object code in table order.
[records.json](records.json) stores symbol, FDE, hash, raw differences,
RELA offsets, destinations, case labels, unwind bytes and the control.
Only the four bytes of each actual PC32, PLT32 or GOTPCREL field are masked.
Checks bind all 27 fields, including the three nested symbols, allocator
slot 0x64df4a0 resolving to 0x635de30 and _Unwind_Resume via 0x63f0a50.
The four tables at 0x91a410, 0x91a680, 0x91a778 and 0x91a6e8 agree in
all 156, 26, 7 and 36 entries respectively. Tag 250 reaches +0x1ba
(`5b 41 5e 41 5f c3`), returning with no payload drop. Tag 261 reaches
+0x60, with two capacity checks and a 16-byte stride for the second buffer.
Nested case 34 reaches +0x234, passing the field at +40 to 0x50f0ad0.
The verifier rejects redirecting 250 to 261 and a separate low-bit flip
at each of 1,261 byte positions. CIE comparison normalizes the personality
reference. CFI matches except four extra trailing DW_CFA_nop bytes on T.
LSDA presence and bytes agree for all four.

## Interpretation and limits

Holding the V34 destructor address in the probe yields a separate 74-byte
body. Removing that reference alone produces an 842-byte outer symbol.
This supports an outlining explanation. It cannot identify the original
inlining constraint. The unit tag 250 fits this cleanup, but so would a
non-dropping scalar payload. Unobserved tags remain layout fillers.

Only 0x50f0280 is new, allocated to foundation as a rust-core dependency.
The three existing support windows, the 0x277e390 lead outside this lane
and the 842-byte 0x5630000 copy receive no additional credit. No raw-equal
function, whole-error layout, dynamic vtable targets, allocator body,
link layout or whole-component identity is established. The next question
is whether the classifier boundary explains the register spill and block
order in the two still unequal-length guards.

# RE-001 #17906 · Which WireQty calls unwind through String cleanup?

Assets/foundation, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f00aaa6bfb03b4c52d03ea4b3193ee0ce6fe956c. Static analysis only.

The RE-004 decimal-string comparison left CFI and LSDA unmeasured.
The historical shift NameError did not reproduce here. The small-limb
loop binds shift from shr[2] before the reciprocal and quotient checks.
See tests.txt for the Linux replay including corrupted operand controls.

## Reproduce from repository root

Python 3.12.3, pyelftools 0.33, Capstone 5.0.7, rustc 1.95.0
(59807616e), existing locked RE-004 workspace and vendored dependencies.
Use two fresh target directories. No captured or linked program runs.

```bash
d=research/work-items/RE-001-node115-wire-qty-normal-form/i17906-unwind-routing
h=research/work-items/RE-004-node115-wire-qty-decimal-string/harness
python3 -m unittest discover -s tests -p 'test_wire_qty*.py' -v
for i in a b; do
  RUSTFLAGS="-C save-temps" cargo build --manifest-path "$h/Cargo.toml" \
    --release --target x86_64-unknown-linux-gnu --offline --locked -j4 \
    --target-dir work/i17906/$i || exit 1
done
python3 "$d/compare.py" > work/i17906/replay.txt && diff -u "$d/raw.txt" work/i17906/replay.txt
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Observations and comparison

The header lookup for VA 0x41c57f0 resolves FDE 0x1296108, CIE
0x103d604 and PC-relative LSDA 0x331cd4. The FDE ends at 0x41c5b83
exclusive. See ../body.objdump.txt for all 237 instructions and raw.txt
for linked bytes, differences, call operands and decoded rows.

* [0x41c5ae1,0x41c5b3a) covers the formatter at 0x41c5aeb and
  formatting-error unwrap at 0x41c5b34. Both have action zero with
  landing pad 0x41c5b61. It tests the capacity at rsp+8, skips the
  deallocator on zero, then resumes unwinding at 0x41c5b7e.
* [0x41c5b3a,0x41c5b83) has no local pad. This includes the sign-bit
  unwrap at 0x41c5b5b, deallocation and resume. The sign branch at
  0x41c57fe bypasses String initialization. No calls precede row one.

Both builds match 867/915 text bytes raw and all 867 outside twelve
four-byte address operands decoded independently. LSDA matches 15/15
without a mask. The CIE differs only in the indirect personality
displacement at +19. The initial FDE comparison failed at length byte
zero. Reading both declared lengths gives 64 target versus 68 linked
bytes. The four additional bytes are DW_CFA_nop. Between length and
padding only the CIE reference, PC and LSDA fields (+4,+8,+17, four
bytes each) may differ. All 43 target CFI bytes match verbatim.
Bit flips change row length, pad and second pad independently. Mutating
a CFA operand or cleanup branch fails comparison outside the masks.

These findings support cleanup routing for this body. Personality,
callee behavior, executable equivalence and hosted CI remain open.
No new text registration or gate. Next check the vtable destinations
selected by the two unwrap paths and the writer.

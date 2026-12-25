# RE-001 #3929 · User map key formatter at 0x24a77e0

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 99dbb52ccc, S3 empty row 21434. Foundation, dependency
rust-core. Static ELF and object comparison only.

## Observations

[Raw records](census.json) cover one complete .text FDE at ELF VA
[0x24a77e0,0x24a782a). The [map formatter](../RE-001-node115-residual-map-debug/)
at 0x2e36d80 loads key and value tables at 0x2e36e71 and 0x2e36e78.
The key table at 0x6433260 has null drop, size 8, alignment 8 and
one R_X86_64_RELATIVE method slot at +24 targeting this FDE.
The value method is 0x27725c0. A load at 0x2e36e8c uses the GOT slot
for DebugMap::entry at 0x167e3c0.

The key method loads through two pointers. It copies the last four
and first sixteen bytes onto the stack to make a temporary address.
The [compiler probe](user.rs) coerces a reference to a double reference
to dyn Debug. The vtable contains a single absolute relocation at +24 to
the compiler's blanket Debug implementation. The following displacements
are four bytes each with addend -4.

| Offset | Kind | Target |
| --- | --- | --- |
| 37 | GOTPCREL | 0x64e0ae0 → 0x150d0c0, 20-byte Display |
| 56 | PC32 | 0x438f6b, template 05 55 73 65 72 28 c0 01 29 00 |
| 65 | GOTPCREL | 0x64df6f0 → 0x1680500, core::fmt::write |

The template renders User followed by a parenthesized field. The
compiler template is identical. The verifier replays existing helper
comparisons at 39/51 raw and 448/448 raw. No new helper or data credit.

## Inference and limits

The template, map context and ABI support a reference formatter with
inlined User Debug. The outer reference method determines dependency
attribution. Names and source type boundaries remain inferred. The
[earlier probe](../RE-001-node115-l1shared-high-subbuilder/address.rs)
supplies a compatible Display implementation. Its crate split and
the optimization level are probe settings. No target link prediction
or component identity claim. Next compare the caller's iterator state
against other map formatters with the same key.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 and Python 3.12.
The probe depends only on std and the pinned repository source.

    p=research/work-items/RE-001-node115-user-map-key-debug
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    d=$(mktemp -d work/user-key.XXXXXXXX)
    for i in a b; do bash "$p/build.sh" "$d/$i"; done
    python3 -B "$p/census.py" "$d/a" "$d/b" > "$d/replay"
    diff -u "$p/offline.log" "$d/replay"
    python3 -B "$p/register.py"
    python3 -B tools/byte_window_overlaps.py
    make verify catalogue-check

Initial capture adds --write to census.py and --register to register.py,
then runs make catalogue. [Both builds](offline.log) reproduce 62/74
raw and 62/62 outside the three fields with opt-level 2. Level 3 moves
the formatter loads before the copy, yielding 37 non-field differences
at the same extent. A bit flip at each stable byte fails. A bit flip
at each field byte preserves the masked comparison but redirects the
operand. CIE and CFA match, no LSDA. Adding one to the FDE length fails.

# RE-005 #3912 · TWAP constructor vtables and MessagePack error cleanup

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses. Base c7571fdad1 with the sibling TWAP
[constructor](../RE-005-i3912-twap-custom/README.md) and
[JSON cleanup](../RE-005-i3912-twap-json-drop/README.md) probes.
Static only. No registration or gate change here.

## Evidence

The constructors reached at 0x292b300+346 and 0x3c4b690+331 each have
three PC32 references to previously opaque data. The table gives
operand offsets in the constructor followed by the linked addresses.

| FDE | String writer | Debug for fmt::Error | Panic location |
| --- | --- | --- | --- |
| 0x2e325b0 | +59 → 0x64512e0 | +146 → 0x6451a00 | +153 → 0x6451310 |
| 0x30461f0 | +62 → 0x6464e90 | +141 → 0x6464ed8 | +148 → 0x6464ec0 |

The type associations follow from the rebuilt symbols. The raw 48,
32 and 24 byte object records agree in each case, including zero
placeholders for pointers. The replay checks all twelve R_X86_64_64
fields against the node's relative relocations. The writer has
size 24, alignment 8. Its drop, write_str, write_char and write_fmt
pointers in order are 0x2df70d0, 0x2cefa50, 0x2cef940, 0x2dd34d0
and 0x3025e60, 0x2f342d0, 0x2f341c0, 0x44dcd70 respectively.
The last is outside this lane and only the edge is recorded.
The first write_fmt refers back to 0x64512e0. The two pairs of
writer methods use different reserve targets, 0x231e050 and
0x43bd910. The zero-sized Debug object has alignment 1, no drop
pointer and one method at 0x2cef920 or 0x2f341a0. Each loads
the five bytes `Error`. Both location records refer to the same
75-byte rustc path at 0x4313e9 ending in library/alloc/src/string.rs,
line 2916, column 14.

## Implementation and comparison

At 0x30461f0+116 and +200 the normal and unwind paths both use
0x3025070. The previous build disagreed at five fixed bytes there.
Following the [vaults experiment](../RE-001-i3925-vaults-error-drop/README.md),
[build.sh](build.sh) keeps the I/O destructor address-taken in the
drop probe and removes the Inner reference. This permits inlining
the Inner cleanup while retaining a 209-byte I/O drop. At +299
and +380, add instructions form addresses instead of the control's
loads. At +448, lea replaces mov. The I/O call operands at +309,
+390 and +453 bind to 0x3025e80, the nested calls at +498 and +768
to 0x302ef40. Both constructor units in the unmodified control
produce the 206-byte I/O variant and all five fixed differences.
This supports an argument promotion explanation. The original
crate organization and compiler decisions remain unknown.

| Compared group | FDEs | Raw equal | Fixed equal |
| --- | ---: | ---: | ---: |
| Constructors | 2 | 354/446 | 354/354 |
| In-range vtable targets | 9 | 819/867 | 819/819 |
| JSON cleanup | 4 | 1207/1311 | 1195/1195 |
| MessagePack cleanup | 3 | 1187/1277 | 1177/1177 |

[comparison.json](comparison.json) records whole compiler bodies,
target hashes, .eh_frame FDE addresses, normalized CIEs, CFI, LSDA
bytes, RELA offsets, addends, resolved destinations and table labels.
Only four-byte PC32, PLT32 and GOTPCREL fields are excluded from
fixed comparisons. The frame reader verifies the personality slot
before clearing the CIE displacement. All CFI lengths agree including
padding. LSDA comparison uses the complete object sections at the
FDE-specified target addresses. It checks 244 bytes across nine
functions. Nine more have no LSDA. Four tables on each cleanup
path contribute 450 signed relative entries. Negative controls cover
truncation, boundary bit flips in code and LSDA, pointer changes
and changes at both ends of each table.

## Reproduce

From the repository root on Linux x86-64, with Python 3.12.3,
pyelftools and Rust 1.95.0. The script reuses the sibling locked
offline builds with five jobs, opt-level 3, overflow checks, ThinLTO
and 16 codegen units. No target or built probe is executed.

```sh
p=research/work-items/RE-005-i3912-twap-fmt
for n in a b; do
  bash "$p/build.sh" "work/fmtbuild11$n"
  python3 "$p/check.py" "work/fmtbuild11$n"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

[Two clean builds](offline.log) reproduce all 18 comparisons,
zero raw-equal functions and 18 relocation-qualified. These are
cross-checks only. The paired writer methods share source, and
the existing registry already covers the cleanup functions.
The probe models error layout and a stand-in Display implementation.
It does not recover the rendered error, prove linked placement,
or establish whole-component identity. Next trace the two reserve
edges to their allocator calls and compare the formatting sink
behind slot 0x64df6f0.

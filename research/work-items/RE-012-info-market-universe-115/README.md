# RE-012 #3921 · How meta builds the universe vector

Component `info-api`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `19867c0722` plus the lane's meta and margin row packets (local
integration `aba8b384f97f4d4fc421c46bcb671373e4ea2fb9`). Addresses are linked
ELF VAs. Static analysis only. No captured or rebuilt program ran.

## Evidence

The [meta probe](../RE-012-info-meta-by-name-115/README.md) matched the
collector as an auxiliary control, with a 497-byte fold and a six-byte
forwarder for each market. [rows.rs](rows.rs) adapts the MIT
[assets fold](../RE-004-node115-token-enumerate-collect/harness/l1/src/te.rs)
and [margin tier](../RE-012-info-margin-rows-115/rows.rs) layouts.
The new build follows the collector's actual symbol references all the
way through the fold to a 634-byte row implementation.

* The call at 0x2f18aab in 0x2f18a60 selects 0x2ee5820. For a valid
  32-byte-stride iterator the collector doubles the byte span, checks
  for allocation overflow, and divides the input span by 32 for capacity.
  At 0x2ee587e zero bytes select pointer 8. At 0x2ee58d5 it passes a
  length accumulator and buffer to the fold. The landing pad calls
  0x2ee9350 at 0x2ee5910 before resuming the unwind.
* 0x2eddfa0 computes the checked product of row +0x50 and 10,000,
  adds the enumeration index, clones a name and passes a 32-byte owned
  record to 0x2f18430 at 0x2ede0c2. Two maps preserve both context
  loads. Declaring a three-value mode before layout puts it at +28
  and the remaining byte at +29. The same record is read by the callee.
* At 0x2f1847b the row builder calls through 0x64e6dc0 to 0x3c43150
  with the word at +24. The unsigned boundary there is 50. It takes
  the first tier in either representation and reads the byte at tier
  +24. The no-root and empty-leaf tree cases retain 3 from 0x2f18499.
  The empty deque selects 3 at 0x2f185c5. The read at 0x2f18559 starts
  a membership check on the asset ID against a tree at row +0x4c8.
* At 0x2f185e9 the second call uses slot 0x64e6c20 with row +0x378 and
  the asset ID. The destination 0x449d7f0 can write just byte 3 at
  return +8 (0x449d80a). The present path at 0x449d902 writes a scalar
  at +0, a tag at +8, a dword at +16 and eight bytes at +20. In the
  consumer, tag 3 clears the output presence word and the dword at
  +44 and selects tag 1 at +59. The eight bytes at +48 and scalar at
  +8 can be unspecified on that path. The model uses MaybeUninit for
  storage whose initialization is conditional.

[settings.py](settings.py) and [settings.log](settings.log) check all
seven ff 15 disp32 sites resolving to this slot in .text. Each decodes
at an instruction boundary from the caller FDE start. 0x2913d41,
0x50d3b14 and 0x50d4524 read byte +8 and compare it with 2 on one
branch. At 0x2c42a2f, 0x55a2ebf and 0x55a3d8f, tag 3 branches past
the scalar and +16/+20 loads. On fallthrough these readers compare
the tag with 2 and contain a double comparison and a zero test on
the +16 word. This supports treating +0 as a double and +16 as
conditionally meaningful. These repeated sites get no window credit.
The scan excludes calls through loaded registers and other encodings.

In the producer, 0x449d82d loads 1.0 at 0x4592b0 before the empty
index fallback with tag 1 and word 0. The alternate branch at
0x449d85f copies 32 bytes from 0x4577c0, a double 5.0 followed by
24 zero bytes. The absent case writing tag 3 is distinct from both.

The mode, delisted flag, table ID and settings names are interpretations.
The projection of the two one-byte source fields is consistent with
[the Main trace](../RE-012-i11361-main-meta/README.md). The full domains
of the tags, initialization guarantees, scalar meaning and original
Rust types remain unknown. The two external functions are declarations
only. No dynamic or wire equivalence follows.

## Implementation and comparison

| Complete FDE, exclusive end | Raw equal | Fields | Placed equal | Role |
|---|---:|---:|---:|---|
| 0x2ee5820..0x2ee591d | 227/253 | 7 | 253/253 | Selected collector |
| 0x2eddfa0..0x2ede1a7 | 476/519 | 11 | 519/519 | Assets control |
| 0x2ee9350..0x2ee93c8 | 112/120 | 2 | 120/120 | Cleanup control |
| 0x2f18430..0x2f186aa | 577/634 | 4 | 593/634 | Unmatched |

One proposed info-api window, zero raw-equal, one relocation-qualified.
No duplicate credit for controls. [census.json](census.json) preserves
all four raw functions and target encodings, the distinct placed buffers,
ELF extents, call-site and CFI bytes and field provenance. [bodies.bin](bodies.bin)
contains just the unplaced collector from the object. Each compiler
RELA field is four zero bytes. Placement uses S − 4 − P with the target
slot for GOTPCREL or the target address for PLT32 and PC32. This is
target-informed. Only the twin search masks those fields. Among all
same-size single-start FDEs the collector is unique in 154 and the fold
in 61. The cleanup has six matches in 522, disambiguated here by the
direct edge. All four LSDA call-site tables agree. Fold and row CFI
have four additional trailing zero bytes each. The enumerate panic
location agrees, while the two overflow sites reference rows.rs instead
of l1/src/asset/pdi.rs at line 32, column 14.

The entire remaining row discrepancy lies in +466..+508. The checker
decodes ten instructions on each side. Rust loads the scalar into xmm0
early and uses xmm1 for the 16-byte name copy. The target reuses xmm0
and loads the scalar after the mode test. The copy store also changes
position relative to the tag selection. The instruction comparison
keeps all 41 differing bytes. Neither reordering nor register changes
are accepted for window credit.

The control build changes the leverage fallback from 3 to 4. Exactly
+107 and +407 change, one immediate for each representation. Each
placed match also rejects a corrupted first byte and each edge shifted
by one. The size model checks zero, one and both sides of the signed
allocation and doubling boundaries. The twin scan excludes ambiguous
FDE starts. Personality, CIE, complete data, vtables, helper closure,
original build graph and component identity remain open. No gate change.
Next trace the consumers of the eight bytes after the +16 word
and retest the order of the scalar load and tag selection.

## Reproduce

Run from repository root on Linux x86-64 with locked offline dependencies
and the versions in [offline.log](offline.log). Use two fresh directories.
The build remaps the generated control's source directory to `variant`.
Without that mapping one control object embedded a different source path.
Initial capture used `--write` on the first census invocation.

```bash
set -e
p=research/work-items/RE-012-info-market-universe-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/settings.py" | diff "$p/settings.log" -
rustfmt +1.95.0 --check --edition 2021 "$p/rows.rs"
for d in work/i20C work/i20E; do
 bash "$p/build.sh" "$d"
 (cd "$d" && sha256sum --quiet -c market.sha256)
 python3 -B "$p/census.py" "$d"
done
diff work/i20{C,E}/market.sha256
```

# RE-001 #3929 · Five nested User map readers in the second decoder copy

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 0c49ae0447. ELF VAs, ends exclusive. All five entries have blank
attribution in RE-001-node115-fde-residual-ledger-s3. Static comparison only.

## Evidence and placement

| Complete .text FDE | Caller and call | Value reader | Constructor | Vec drop | Inner stride |
| --- | --- | --- | --- | --- | ---: |
| 0x596b740..0x596bb10 | 0x4a102c0 +0x135 | 0x48a9930 | 0x4db27b0 | 0x5b4b5d0 | 112 |
| 0x5972950..0x5972d20 | 0x4b96250 +0x135 | 0x4b5f410 | 0x4db45f0 | 0x5b507f0 | 96 |
| 0x5974670..0x5974a40 | 0x4ae1120 +0x135 | 0x4ab2710 | 0x4db9750 | 0x5b4efb0 | 16 |
| 0x5976790..0x5976b60 | 0x4c0abd0 +0x135 | 0x49d1830 | 0x4db1680 | 0x5b4e320 | 96 |
| 0x5986210..0x59865e0 | 0x4a54f90 +0x135 | 0x48e8e20 | 0x4db6ca0 | 0x5b4fdb0 | 112 |

Each writer of the row vector caps the length hint at 0x4924 (1 MiB
divided by 56, rounded down). Zero bypasses allocation and the empty path
stores the capacity register at +0x218. The key call at +0xcf passes User
from 0x45a0ec to 0x479cce0. The value call is at +0x11e. Five different
growth slots resolve to 0x43bbe90, which sets r9d to 56. Failed construction
takes the duplicate key path through 0x9385ec and 0x4891b10. The normal
vector drop distinguishes the inner strides by multiplication by 112,
a five-bit shift followed by multiplication by three, or a four-bit shift.
The [earlier drop packet](../RE-001-node115-nested-row-vec-drop/) independently
identified the two 96-byte cases. Each reader has its own unwind row and
vector drops. [records.json](records.json) gives all 90 code operands,
call sites, .eh_frame offsets, normalized CFI rows, LSDA bytes, comparison
metrics, helper sizes, digests and raw difference offsets.

## Reconstruction and controls

The evidence supports the foundation L1Map visit_map implementation over
User and nested maps. The 20-byte User, 32-byte map and padding occupy
56 bytes. The inner keys and values in [module.rs](module.rs) are layout
stand-ins. The three specializations produce the same 976 unlinked bytes,
so the code section alone cannot identify the inner types. Their cleanup
symbols and target strides govern selection. Each target counts once.

[build.sh](build.sh) uses the repository MIT second-copy L1Map and User
definitions from [the visitor packet](../RE-001-node115-foundation-l1-map-serde-visitors/).
Separating the allocation module resolves the previous 980-byte probe's
constant zero. Instantiating append in the keys crate yields the indirect
growth call. [custom.rs](custom.rs) retains the iterator, cleanup and shared
error functions. Without retaining Error::custom the exploratory probe
inlined duplicate key handling (1,038 bytes with inline threshold 225).
These are probe choices. Original module boundaries and compiler flags
remain unknown.

Two builds agree on [objects.bin](objects.bin) and all five records.
The symbol labels omit LLVM's .llvm. suffix for internal symbol uniqueness.
Only 18 four-byte compiler PC32, PLT32 and GOTPCREL fields per body, all
addend -4, are excluded from the aligned comparison. Each target has
914/976 raw and 904/904 fixed bytes equal. Total 4,570/4,880 raw, 4,520/4,520
fixed. Zero raw-equal bodies. Each decoded field must reach its listed
destination, including the two literals, RELATIVE slots and the
_Unwind_Resume PLT entry. Each 60-byte exception table matches directly.
Sixteen interpreted CFI rows per body agree after making PCs relative and
normalizing whitespace. The checker rejects flipping one bit in each code
or LSDA byte and truncating each function (5,185 controls).

The key decoder, custom error and three drop helpers per case agree outside
their own compiler fields. No helper credit. Local value dispatch is 2,072
versus 2,073 bytes, constructor 475 versus 469, growth 88 versus 100.
Transitive calls, concrete inner types, final linking, CIE/personality
encoding and full identity remain open. No gate change. Next compare the
inner dispatchers and the row readers they select.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
Python 3.12.3, pyelftools 0.33, Capstone 5.0.7 and GNU readelf 2.42.
The existing RE-006 TWAP harness supplies locked offline dependencies.
Opt-level 3, checked overflow, 16 codegen units, ThinLTO import limit 65.
Only saved object sections are inspected. No target or probe execution.
Initial capture used --record followed by --register and make catalogue.

```sh
set -e
p=research/work-items/RE-001-node115-nested-user-map-readers
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/user-maps-a work/user-maps-b; do
    python3 -B "$p/check.py" --check "$d" >"$d.log"
    diff -u "$p/offline.log" "$d.log"
done
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

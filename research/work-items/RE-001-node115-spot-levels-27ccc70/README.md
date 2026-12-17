# RE-001 #3906 · Signed keys in the spot book level readers

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 8a7eaf99e6. Static ELF VAs throughout. Which key does
the level map decode, and which instantiations belong to spot books?

## Observations

The [owner inventory](../RE-001-node115-foundation-owner-evidence/functions.tsv)
identifies three foundation map readers. [offline.log](offline.log) records
the direct calls from the [spot_books branches](../RE-001-node115-spot-orders-27f5810/)
through Book, including the references to `levels` at 0x18de115 and
0x1f482a4. Each chain alternates enclosing FDE start and E8 call site.
The last FDE dispatches to the corresponding visitor below.

| Input | Site | Half-open FDE | Raw equal | Equal outside fields |
|---|---|---|---:|---:|
| MessagePack map | 0x1b5ca55 | 0x27ccc70..0x27cd199 | 1242/1321 | 1241/1241 |
| MessagePack array | 0x1b5cb03 | 0x27d30e0..0x27d3501 | 982/1057 | 981/981 |
| JSON array | 0x2d6f971 | 0x2816e50..0x2817151 | 703/769 | 701/701 |

The map caps its allocation hint at floor(1048576/136) = 7710 at
0x27ccc8f. At 0x27ccde1 the indirect call through 0x64e2578 reaches
0x33ed210..0x33ed571. This decoder sign-extends an i8 at 0x33ed423,
branches on zero at 0x33ed435 and stores the nonzero result at 0x33ed43b.
The error arm loads vtable 0x646c070 at 0x33ed51c. Its +24 method
0x38db880 loads the 13 bytes `a nonzero i64` at 0x9451a0. The short-read
descriptor 0x641ccb0 names `failed to fill whole buffer`.
The builder at 0x2dab690 compares keys 136 bytes apart at 0x2dab6dc.
All three visitors have the `duplicate key` path through 0x5f7454.

## Implementation and controls

[The Rust probe](src/lib.rs) uses the wave5 SmallMap decoder with
NonZeroI64 and the RE-008 Level<SpotMarket> model. This is a signed key
on this path. How callers encode side and price into that key remains open.
The spot attribution follows the caller chain and distinct destinations.
The decoder's Rust source name and full Level wire layout remain inferred.

With the imported spot price decoder at six map_rows codegen units,
the map body measured 1316 bytes with an outlined newtype call.
With NonZeroI64 alone at six units it measured 1262 bytes. The allocation
and marker decode agreed but the error cleanup called Vec::drop.
Rooting the priority BTreeMap consuming iterator at ten units produced
the 136-byte stride loop calling 0x22ffc20. This extra root exercises
the standard library specialization used by Level cleanup. It does
not establish the original compiler partition.

Two clean builds reproduce 2927/3147 raw bytes, 2923/2923 outside
56 four-byte PC32, PLT32 or GOTPCREL fields (addend -4). Zero complete
raw matches. [census.json](census.json) pins each operand, body hash,
FDE instruction stream and the 212 matching LSDA bytes. [levels.py](levels.py)
rejects opcode flips and detects a redirected memcpy even though that
change passes masking. The key decoder compares 825/865 raw and 821/821
outside eleven fields, including an operand check of its jump table.
Changing MOVSX to MOVZX or JE to JNE fails. The comparator checks the
diagnostic string, vtable method and the selected GOT pointees directly.

The [perpetual specializations](../RE-001-node115-perp-levels-27dd7b0/)
pass masking with four changed destinations each, including 0x279c010
as an out-of-lane map control only. Together the packets cover six
different FDEs and four distinct object body hashes. No helper credit.

## Reproduce

Run from the repository root on Linux x86-64. The script prints versions,
builds the locked probe twice offline with rustc 1.95.0, ThinLTO, overflow
checks and saved objects, then verifies both comparisons and the census.
It never runs either executable. The shared imports are the RE-001
untriggered and precompile comparisons and the RE-008 alt-state census.

```sh
p=research/work-items/RE-001-node115-spot-levels-27ccc70
bash "$p/check.sh" spot >work/spot-levels.log
cmp work/spot-levels.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Builder and cleanup

Without taking the builder's function pointer, its 533 bytes gave
331 raw equal and 148 differences outside fields. The final expression
in the probe keeps the builder available for an indirect call. This
retains the return register move and changes register allocation.
The resulting 0x2dab690..0x2dab8a5 comparison gives 479/533 raw,
477/477 outside 14 fields. The log gives offset, relocation type and
ELF destination for each field, plus CFI and LSDA. Mutating the
136-byte stride, the 64-entry deque limit or the 21-entry sort
threshold fails. On duplicate keys the scan at +0x4c falls through to
cleanup. Counts above 64 go to 0x23b1c90. This collector, deque
shrink 0x24d6ff0, insertion sort 0x26cac90 and vector and deque cleanup
at 0x2de68b0 and 0x2dea5a0 compare equal outside fields.

The 243-byte row drop matches 0x2778250 but differs at 111 non-field
bytes from 0x22ffc20. The latter branches on overflow after negating
the word at +88. Only i64::MIN takes the tree path. Zero skips the
ring release. The former inverts that branch and places the tree path
first. The separate cleanup_paths check compares both block sequences,
checks jumps, padding, allocator slots and the common iterator call.
This explains the body mismatch without granting it byte credit.

## Remaining gaps

The tuple and JSON readers, row cleanup 0x2778250, vector cleanup
0x277ac70 and grow routine match outside fields. The map value decoder
at 0x1b31cf0 is 7014 bytes versus 9302 compiled. The sort at 0x3701e90
is 305 versus 266. The priority iterator at 0x2447830 is 938 versus
958 in this build and matches in the perpetual build. Next isolate
the Level field decoder in 0x1b31cf0. Full helper linkage, deeper
data, vtables, CIE/personality, other call paths and whole-ELF identity
remain open. No gate change.

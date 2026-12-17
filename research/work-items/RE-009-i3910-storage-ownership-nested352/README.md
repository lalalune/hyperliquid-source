# RE-009 #3910: tag-352 nested ownership and callback ABI

- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Component: storage/snapshot caller ownership of a **shared** error-cleanup
  family. No exclusive storage ownership is claimed for either helper.
- Source revision: `544a0bb0202b8d68690f072089d4675792b309a1`.
  Overlap review: fetched main `a3b36188d87ce1d2586de20425b261b58850664f`.
- Status: observed instructions, relative table, exception metadata and ABI;
  inferred cleanup/type terminology; original enum identities remain unknown.
- Scope: complete two nested helper FDEs and their three direct incoming edges.
  Static parsing/disassembly only; no target execution or emulation.

## Missing proof resolved

The preceding selector-drop packet identifies outer tag 352 as a tail call to
`0x230d060(object+16)` but leaves that helper open. This packet resolves its
36-entry byte-tag table, its delegated helper `0x2311590`, a nested qword
selector's unusual inactive intervals, callback argument placement, and the
dynamic payload's normal and exceptional release ABI.

Reviewed prior selector-drop, snapshot-selection, explicit-selector-rejection,
snapshot-selectors-rust and storage-mapped-inventory evidence. Searches of the
working tree and fetched main found no interpretation of these two helpers:
the residual/twin ledgers list addresses without this ownership recovery.
The digest-bound seed catalogue has no inferred reference-address seeds.
No checkpoint-scanner or existing Rust implementation is changed.

## Evidence

All addresses are original ELF virtual addresses, not file offsets or rebased
analysis addresses. `records.json` retains actual FDE/CIE/LSDA coordinates,
body hashes, all branch instructions, table bytes/destinations, direct xrefs
and allocator relocation. `instructions.tsv` contains the full two bounded
bodies, original bytes and Capstone output. GNU objdump independently checks
every instruction start. No operand masking or normalized comparison.

| Entry | FDE end (exclusive) | Bytes | LSDA |
| --- | --- | ---: | --- |
| `0x230d060` | `0x230d1db` | 379 | `0x20e060` |
| `0x2311590` | `0x2311670` | 224 | `0x20e5a0` |

The parent adds 16 to RDI at `0x23082a5`, then tail-jumps at
`0x23082b0`. Let **P** be that adjusted pointer. The nested helper reads
one byte from P. Table `0x5ea3f0` has 36 signed i32 offsets relative to the
table base; a prior unsigned comparison guards its domain.

| Byte at P | Observed normal path |
| --- | --- |
| 3 | Classify qword P+16 as described below. |
| 15 | Tail-call `0x2311590(P+16)`. |
| 21, 27, 29, 30 | If qword P+8 is nonzero, release pointer P+16 with that size. |
| 31 | If qword P+16 is nonzero, release pointer P+24 with that size. |
| 34 | Release pointer P+56 only if signed size P+48 is positive. Then independently, if qword P+24 is neither 0 nor 2 and size P+40 is nonzero, release pointer P+32 with size P+40. |
| Other values 0–35 | Return without reading payload. |
| 36–255 | Dynamic payload at P+8, metadata pointer at P+16; see below. |

For byte 3, qword **q = *(P+16)** is reduced by 38 with an unsigned borrow
test. A borrow selects 11; otherwise the result is q−38. Results below 11
and equal to 12 return; 11 delegates to `0x2311590(P+16)`; above 12 uses
dynamic payload P+24 and metadata P+32. Thus:

- q <= 37 or q == 49 delegates;
- q in 38–48 or q == 50 returns without payload cleanup;
- q >= 51 uses dynamic cleanup directly.

These are raw-word partitions. They do not assert valid enum values or safe
memory layouts for arbitrary input words.

## Delegated helper and composed ownership

Let **H** be the argument to `0x2311590`. It reads a qword at H. For
q <= 36, mask `0x1fff3fffff` returns immediately for every value except
22 and 23. Values above 36 use dynamic payload H+8 and metadata H+16.

- **22:** if the pointer at H+8 is null, return. Otherwise load the callback
  from that pointer+32 and tail-dispatch with **RDI=H+32, RSI=*(H+16),
  RDX=*(H+24)**. This is a three-argument indirect tail call, not the
  one-argument metadata[0] drop used on the dynamic route. Its target identity
  and the meaning of those arguments remain unknown.
- **23:** release pointer H+16 only when signed size H+8 is positive.
  This distinguishes the sign-bit boundary from the nonzero checks above.

Composing both bodies for byte 3 gives callback cleanup only at q=22,
signed-buffer cleanup only at q=23, dynamic cleanup at q=37,49 and all q>=51,
and no payload cleanup for the other raw words. In particular, the delegated
q=37 and q=49 routes are dynamic despite the intervening inactive intervals.
This composition is new evidence beyond the parent's primary tag dispatch.

## Dynamic release and exception ownership

Both helpers treat metadata[0] as an optional drop callback. If nonnull they
call it with RDI=payload. On normal return (or a null callback), metadata[1]
is the release size; zero skips release. Metadata[2] supplies alignment.
All seven release call/tail sites resolve to slot `0x64df4a0`, whose ELF
RELATIVE addend is `0x635de30`. The prior packet identifies this as the
allocator release family; allocator implementation is not reconstructed here.

For nonzero size, EDX is zero when alignment <= size and alignment <=16;
otherwise EDX is the trailing-zero count of alignment. Four identical
instruction sequences establish this calculation in both normal and unwind
paths. The arithmetic checks include raw size/alignment words outside valid
Rust Layouts; they do not authorize those layouts. Valid nonzero power-of-two
alignment is assumed when interpreting the result as allocator flags.

Both LSDAs omit LPStart/type-table encodings and use ULEB128 call-site
encoding. The three dynamic calls have action=0 cleanup entries:

| Call | Protected range | Landing pad |
| --- | --- | --- |
| `0x230d0ea` | `0x230d0e7..0x230d0ec` | `0x230d1a4` |
| `0x230d162` | `0x230d15f..0x230d164` | `0x230d1a6` |
| `0x231160a` | `0x2311607..0x231160c` | `0x231163b` |

The first landing pad jumps to the second. These pads save the exception
pointer, perform the same size-guarded release and flag calculation, then
call `0x63f0a50` (objdump labels `_Unwind_Resume@plt`). They do not call
metadata[0] a second time. Thus payload allocation release is retained even
when the dynamic drop unwinds. Tail-called callbacks/helpers have no local
return-site cleanup established by these FDEs. Full unwinder and allocator
closure, and exceptional behavior inside the unknown callbacks, remain open.

## Replay and controls

Run from repository root on Linux with Python 3.12.3, Capstone 5.0.7 and
GNU objdump 2.42:

```sh
python3 -B research/work-items/RE-009-i3910-storage-ownership-nested352/verify.py
(cd research/work-items/RE-009-i3910-storage-ownership-nested352 && sha256sum -c MANIFEST.sha256)
```

The verifier authenticates the complete target, reparses its FDEs and LSDAs,
checks every direct branch destination and selected incoming tail, and compares
the full evidence records and disassembly exactly. `--record` regenerates
only this packet's records and instruction export. Existing MIT ELF/FDE readers
are reused without modification.

Positive checks: 256 byte classifications, 68 qword boundary values including
37/38,48/49/50/51 and u64 sign/wrap boundaries, composed child dispatch, and
832 size/power-of-two-alignment arithmetic pairs. Negative controls: 36 changed
table destinations (each another valid instruction start), every truncation of
both LSDA records, and six altered LSDA encoding bytes: **85 rejected
table/LSDA controls**. Invalid raw-word and layout-field inputs are also rejected.
These check static classification and parsers; they are not differential target
execution or proof that every classified value is a valid object.

## Verification and gaps

`offline.log` records the focused passing run. `validation.txt` records
`make -j2 doctor verify` and `make -j2 reproduce`, their log hashes and the
development failures corrected before the successful run. Full-suite/catalogue
integration is assigned to the coordinator.

Independent Rust implementation and two-build comparison: **not yet
implemented/measured**. This packet closes two bounded helper/ABI questions,
not snapshot identity or an entire ownership graph. Outer tags 126/137,
concrete dynamic metadata and callback constructors, original enum/type names,
and whether snapshot parsing can produce outer tag 352 remain unknown.
No shared registry or gate changes. Next: find a concrete constructor for the
q=22 callback state or a metadata object reaching this shared nested cleanup.

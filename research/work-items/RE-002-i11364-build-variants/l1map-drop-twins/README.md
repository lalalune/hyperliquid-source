# RE-002 #11364 · Which unmatched L1Map cleanup targets have compiled twins?

Foundation across modules. Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 43589c552d0716a1a6044540f7508a605abdc74d. Static observations only.

## Reproduce

Repository root, Python 3.12.3, Capstone 5.0.7, rustc 1.95.0.
Reuse the sibling saved ThinLTO objects or regenerate them with the
first command (locked offline release, v0 symbols, unresolved link
allowance). One build, repeated static comparisons, no node execution.

~~~sh
p=research/work-items/RE-002-i11364-build-variants
bash "$p/l1map-visitor-frames/build.sh"
b=$p/l1map-drop-twins
python3 -B "$b/twins.py" > work/i11364/twins.out
cmp "$b/twins.log" work/i11364/twins.out
(cd "$b" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

- Change types: non-ui
- Proof of change: Two of 48 caller-name negatives have full compiled code and unwind equivalents elsewhere in these 191 objects. One is outside the sibling bulk and variant join. The original named candidates still fail.
- Test results: Repeated output agrees. Reject truncated text, first-byte mutation and changed exception specification terminator. Flipping a resume displacement bit passes masked comparison but fails destination equality. Repository catalogue-check failed in tools/byte_progress.py:390 with Comparison evidence must be hash-pinned on this base.
- Runtime logs: [Offline comparison](twins.log) records 49 lookup rows including the positive control. Scan rows give target VA, FDE size in text bytes, text digest, same-size definitions and matches. Target rows preserve raw code, CIE, FDE and LSDA with ELF VAs. Object rows identify section, offset, extent and aliases followed by the same four raw blobs. Edge rows give displacement offset, relocation kind, symbol, PC-relative target and final destination.

## Implementation and comparison

Lookup by zero-based rank among sorted FDE starts. Check header frame
pointer, count and size, then resolve both signed data-relative fields
at each selected rank. Compare complete STT_FUNC bodies outside four-byte
PLT32 and GOTPCREL fields. Check opcodes and resolve target edges separately.
Compare CIE personality, initial PC and LSDA via referents, retaining
CFA padding. All 15 matched definitions across three placements agree
on unwind and literal 29-byte LSDAs including filter -1, empty specification
and no positive type entries.

| ELF text interval, exclusive end | Definitions matching | FDE | LSDA |
| --- | --- | --- | --- |
| 0x277a9b0..0x277aa4a | 5/84 | 0x11391f0 | 0x2340b8 |
| 0x2782480..0x278258e (control) | 5/20 | 0x113b178 | 0x234bc4 |
| 0x5b242d0..0x5b243de | 5/20 | 0x13b8c04 | 0x3f3934 |

At 0x277a9b0 the alternate ValueState definitions use different type
parameters. Offsets 81 and 113 are direct and indirect tail jumps.
This is only a code and frame match. The prior join already includes it.

## Results and limitations

Carry **node115-p02-decode-5b242d0** into the next unwind join. Header
rank 119261 at 0xc87934 points to its FDE. Calls at 0x5990d0f and
0x59cd28f reach this placement. The original alt_state_decode_d candidate
spans 162 bytes. Five other definitions agree with the 270-byte registered
slice, also used for 0x2782480. Their target calls differ as follows.

| Displacement offset | 0x2782480 | 0x5b242d0 |
| --- | --- | --- |
| 69 | 0x247c0f0 | 0x524fc70 |
| 215 | 0x2447f90 | 0x51dc470 |
| 252 | 0x246e3a0 | 0x5242510 |

The first call has landing offset 235. Cleanup calls through field 252
with landing offset 264 for panic and resumes via field 260 otherwise.
The sibling BTree packet compares both destinations in each of the last
two rows. Type identity and full helper equivalence remain unresolved.
No new text registration or gate. 46 negatives remain in this build.
Next compare 0x524fc70 against the other BTree drop bodies and panic data.

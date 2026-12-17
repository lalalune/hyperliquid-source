# RE-009 #3910: snapshot rejection ownership dispatch

- Component: storage caller ownership; the callee is shared with exchange/ABCI,
  **not an exclusively storage-owned function**.
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source/reference revision: `1adeb7f9141e8f00ffc700769619bc631a1c700f`.
- Observation: complete primary tag routing and selected cleanup argument paths.
  Inference: ownership/drop terminology. Domain types and enum names remain unknown.
- Static inspection only. No captured code execution, emulation, or network services.

## Missing proof resolved

The snapshot prefix reconstruction (`RE-014-node115-snapshot-selectors-rust`)
only classifies tags 266–351 as returning from `0x2308120`; other routes are
explicitly unclosed. `RE-009-node115-explicit-selector-rejection` establishes
its two calls but leaves helper effects unnamed. Exchange drop wave3 binds the
same helper as a large enum drop without identifying its internals. This packet
resolves the helper's primary tag dispatch and selected payload ownership
boundaries, including the snapshot limit-error case. It does not add another
implementation or repeat the checkpoint scanner's established listing work.

Overlap review included those packets, checkpoint-discovery/listing/scan-calls,
storage-mapped-inventory, the db crate map, and the existing span-record-cleanup
packet for nested callee `0x2308f50`. The catalogue seed list is empty for the
pinned digest; the storage inventory's selector entries are source-cited leads,
not evidence assigning this shared drop exclusively to storage.

## Evidence

All coordinates are original ELF VAs; the verifier resolves file backing from
ELF sections, rejects unbacked ranges, and parses actual `.eh_frame` records.
The complete FDE is `0x2308120..0x23082ff` (479 bytes, 135 instructions).
`instructions.tsv` retains its original bytes and full Capstone disassembly;
GNU objdump independently agrees on all instruction starts. `records.json`
contains FDE/LSDA coordinates, all branch instructions, signed-relative table
bytes/targets, snapshot call xrefs, and the release relocation. No operands are
normalized. Full LSDA behavior is not reconstructed.

The selector owner is `0x22b7510..0x22b7d43`. Its calls at `0x22b7b1e` and
`0x22b7b94` both target this helper; the store at `0x22b7afe` supplies tag
`0x158` on the length-limit path. That tag reaches epilogue `0x2308274`
without a payload read or release. The prior rejection packet supplies the
conditional selector cleanup outside this helper: this result does not mean
that the whole rejected request has no cleanup.

The first table at `0x5e9d98` covers tags 61–216 (156 signed i32 entries),
the second at `0x5ea008` covers 240–265 (26 entries). Range checks prevent
access outside those domains. A secondary table at `0x5ea070` covers byte
subtags 0–6. The first two use table-relative signed displacements, not
absolute pointers or offsets relative to individual cells.

| Primary tags (decimal) | Destination | Normal-path ownership observations |
| --- | --- | --- |
| 61, 200, 392 | `0x23081e6` | Release only if signed qword `object+8` is positive; pointer at `+16`. |
| 62, 82, 104, 134, 135, 189, 199, 240, 263, 265, 367, 381 | `0x23081f4` | Release if qword `+8` is nonzero; pointer at `+16`. |
| 126, 137 | `0x230814c` | Load pointer at `+8`, then tail-dispatch through its first qword. Dynamic target unresolved. |
| 192 | `0x2308210` | Byte `+8`: 0/1 tail-drop `object+16` through `0x2308f50`; 5/6 release pointer `+24` with size `+16` if nonzero; 2/3/4 and values above 6 return. |
| 193 | `0x2308249` | Niche qword `+8`: `2^63` tail-drops `object+24` through `0x2308f50`; `2^63+1..+3` return; other words use nonzero-sized release at pointer `+16`. |
| 194 | `0x230827c` | Box at `+8`: discriminant 0 conditionally releases box pointer `+8`, size `+16`; discriminant 1 drops box `+8` through `0x2308f50`; other discriminants skip inner cleanup. Normal paths then release the 40-byte box. |
| 215, 216 | `0x230823a` | Release pointer `+24`, size `+16`, only when size is nonzero. |
| 261 | `0x2308181` | First release pointer `+16`, size `+8`, if nonzero; then independently release pointer `+40`, size `(+32)<<4`, if `+32` is nonzero. |
| 352 | `0x23082a5` | Tail-drop `object+16` through `0x230d060`. |
| All other raw u16 values | `0x2308274` | Return without reading payload. |

Release calls/tails set EDX=0 and use slot `0x64df4a0`, whose ELF
R_X86_64_RELATIVE relocation is `0x635de30`. The prior exchange packet
identifies that target as `_rjem_sdallocx`; this packet independently verifies
the slot/addend, not allocator implementation. The distinctions between signed
positive and nonzero, and between the two release sizes for tag 261, matter to
an eventual ownership model. Size shifts have machine wrapping semantics;
this is not permission to supply arbitrary invalid layouts.

## Replay and controls

From repository root, Python 3.12.3 and Capstone 5.0.7:

```sh
python3 -B research/work-items/RE-009-i3910-storage-ownership-selector-drop/verify.py
```

`--record` regenerates the two static evidence files from the authenticated
artifact; the default compares them exactly. The script uses existing MIT
ELF/FDE readers, no generated index or target runtime. It checks all 65,536
u16 branch classifications against the independent explicit nondefault tag
sets: 24 tags select nondefault primary destinations and 65,512 return
immediately. This denominator includes invalid enum discriminants and is
**not** function coverage or accepted-input coverage.

Controls cover negative/out-of-range u16 values, unbacked/negative read ranges,
signed-size boundaries 0, 1, `2^63-1`, `2^63`, `2^64-1`, 479 individual body-byte
integrity mutations and all 189 table destinations changed to a different valid
instruction start. The latter fail the tag-map validator even though they remain
in the owning FDE. Integrity mutations are not semantic equivalence tests.

## Verification and remaining gaps

`offline.log` contains the actual focused run. `validation.txt` records baseline
checks and Git freshness limitations. No Rust implementation or two-build identity
comparison is claimed; helper implementations, allocator closure, dynamic drop
vtable, exception-table interpretation, original enum validity and full snapshot
contents remain open. All observed routes assume readable correctly laid-out
objects and normally returning nested cleanup. Invalid raw tags are classified
arithmetically only; they are not claimed to be valid objects.

No registry or gate changes. Next: identify the actual vtable/pointer constructors
for tags 126/137 on a concrete parser-rejection path, and distinguish which of
these shared error variants the snapshot parser can actually produce.

# RE-010 #3915 · vec::IntoIter drop with 0x288-byte elements (0x59ce340)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

0x59ce340 (266 B FDE) is called at eight sites in four unregistered functions:
0x5551d00 and 0x5552cc0 (owners.tsv: lead `component:exchange`, by callers),
0x5b018a0 (lead `component:exchange`) and 0x5b03040 (owner unknown). No window covered it.
It is alloc's generic `<vec::IntoIter<T> as Drop>::drop`, so the window carries
`dependency: rust-alloc` and is attributed to the exchange component of its callers.

## Evidence

Change types: non-ui

[lib.rs](lib.rs) models the element layout only, after the `A185` model of
[RE-001-node115-foundation-drop-layouts](../RE-001-node115-foundation-drop-layouts/probe/node.rs)
(registered drop glue 0x5628b10 / 0x5b13310 of the same two-record type, called right before
0x59ce340 at 0x555271c and 0x5552b76): `Row(A185, [u64; 7])`, 0x288 bytes. Field names and the
meaning of the rows are unknown. [main.rs](main.rs) holds the jemalloc `sdallocx` allocator of the
RE-009 IntoIter packets. [record.py](record.py) builds `lib.rs` as an rlib with rustc 1.95.0
`-Copt-level=3 -Coverflow-checks=true -Ccodegen-units=2`, links `main.rs` with `-Clto=thin
-Csave-temps`, takes the post-LTO object holding the drop and compares it with the native FDE.

| Native | Bytes | Non-relocation equal | Relocations bound |
| --- | ---: | ---: | ---: |
| 0x59ce340 | 266 | 258 / 258 | 2 |

Relocation-qualified (not raw-equal: the two GOT fields differ), newly registered as
`node115-fp-exchange-row288-intoiter-drop-59ce340`. Both fields are `_rjem_sdallocx` through
GOT 0x64df4a0 (the hoisted `mov r12` for the per-element frees and the buffer's tail `jmp`).
An opcode mutation is rejected and a destination mutation is detected. The 266-byte census over
all FDEs finds only 0x59ce340. All numbers are in [offline.log](offline.log).

Observations (bytes): the iterator is `buf, ptr, cap, end`; the count is (end - ptr) / 0x288
(multiplier 0x329161f9add3c0cb after `shr 3`, then `shr 4`). Per element there are four
`Option<Vec<[u8; 32]>>` frees: caps at +0xc0, +0x60 (only when the u32 tag at +0x38 is not 2),
+0x1e8 and +0x188 (tag at +0x160), each tested with one `test; jle` (cap 0 or the None niche
0x8000000000000000). The buffer is freed with size cap * 0x288, flags 0.

Build findings (inferences from the controls, all rejected, see compiled.json):

- The single `test; jle` niche-and-empty test appears only when the element glue was optimized
  in its own unit before ThinLTO inlined it. Without the two extra users `b`, `c` of the element
  drop, or with 3 units, the drop is 318 B with separate `cmp MIN` / `test` pairs; with 1 unit
  the drop is inlined into its caller and no symbol is left.
- Without the `UnsafeCell` around `Option<Vec<_>>` rustc moves the vector first and the body is
  249 B with other offsets.

Unknowns: the real element type and field names; why #115 has a separate element-glue unit
(the codegen-unit split of the real crate is not modelled).

Reproduce: `python3 record.py --out <scratch dir>` (add `--write` to rewrite bodies.bin and
compiled.json). Test: `tests/test_exchange_row288_intoiter_drop_59ce340_115.py`.

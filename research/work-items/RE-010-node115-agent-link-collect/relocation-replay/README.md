# RE-010 #3914 · Agent-link retention at 0x3d973d0

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

At `75ac873a2a` the original comparison failed on the source-body digest
after linking. The [offline trace](offline.log) records two Rust 1.95.0
builds using the packet's locked Cargo command and separate output roots.
Both have identical text. The original source digest begins `14616eb3`
and the observed rebuild begins `7904ce28`. The reason for the changed
link layout is unknown. The only differing bytes are the low two bytes
of each of four 32-bit displacements.

| Offset | Archive displacement | Rebuild displacement | #115 destination |
| ---: | ---: | ---: | ---: |
| 116 | 0x3068 | 0x2d38 | 0x4716520 |
| 211 | 0x484e1 | 0x48291 | 0x64dfb50 |
| 387 | 0x48431 | 0x481e1 | 0x64dfb50 |
| 590 | 0x562e | 0x52ae | 0x3900b00 |

Both middle references reach the same memcmp import. The outer calls
retain their previous boundary-only classification. The target FDE
still has 616 of 631 raw bytes and 615 of 615 non-field bytes equal.
The entire previous report and body remain pinned. Only the source
digest in the fresh report varies. No additional window is registered.

Run `python3 -B -m unittest -v tests/test_l1_shared_agent_link_collect_115.py`.
The verifier checks the actual probe destinations before comparing the
two complete records. The controls mutate every byte of the second body,
each target address and its source digest. Independently, flipping the
low bit in each displacement byte and checking the decoded destination
against the linked symbol or import rejected all 16 changes per build.

## Additional checkout at 553633f898

Two fresh builds in this checkout have identical text and a third
631-byte layout with SHA-256
`ec67b1e998f96474984b4034b2204d95c9d31540b353537cb71dcaf00ab053d6`.
The four displacements in offset order are 0x2ea8, 0x48411, 0x48361 and
0x51fe. Both import references reach the same memcmp slot at 0x648a8.
The [trace](alternate.log) records seven changed bytes against the archive,
resolved destinations and 16 rejected field changes per build. The
test mutates all 631 positions independently for both relinks. Unseen
layouts still require comparison against the actual linked probe.

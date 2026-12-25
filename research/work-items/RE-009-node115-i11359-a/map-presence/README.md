# RE-009 #11359 · ABCI restart map presence and duplicate cleanup

Storage / abci, Linux x86-64 node #115, artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f00aaa6bfb03b4c52d03ea4b3193ee0ce6fe956c. Static observations
and an independent Rust projection under normal allocation and return.

## Evidence

The parent packet follows local reader call 0x26a38aa. The sibling
map-integer-keys stops at the key decision. This extends both through
the pair loop. All addresses are ELF VAs. offline.log records FDE extents,
whole body hashes, selected instruction bytes and readelf relocations.

* 0x1b450bf clears stack +0x38. Both zero (0x1b451d1) and the eight
  bytes of exchange (0x1b45459 through 0x1b454ed) reach 0x1b454ee.
  A null slot permits 0x199ce60. Discriminator other than 2 goes through
  two memcpy calls and allocation of 0x27a8 bytes, storing the pointer
  at 0x1b4510f. Discriminator 2 copies +0xb8 to that slot and checks
  inner tag 9. The model assumes successful children yield non-null.
* 0x1b4511d counts completed pairs including the tag-9 return from
  0x19ccaf0. Zero pairs and exhaustion without a pointer converge on
  the missing field template at 0x4325c4. A present pointer at exhaustion
  reaches tag 9 and depth restoration at 0x1b4603a.
* A second recognized key branches at 0x1b454f6 before another value
  call. Template 0x43351a says duplicate field. Both diagnostics use
  0x458fc8 and 0x18be120, which writes tag 6. Only duplicate takes
  0x1b461c6 to 0x1b4600b with the saved pointer in R12. The call to
  0x18802e0 and size 0x27a8 passed to slot 0x64df4a0 match the normal
  path of 0x18a1190. This supports dropping the prior Exchange once.
  Both errors pass through 0x1b4607c without the success depth increment.

## Replay

Repository root, Linux x86-64, Python 3.12.3, Capstone 5.0.7, GNU readelf
2.42, rustc 1.95.0. Use make fde-index if the decoded FDE index is absent.
The Python reader uses the sibling packet's ELF and Capstone helpers.

```sh
p=research/work-items/RE-009-node115-i11359-a/map-presence
python3 -B "$p/replay.py" >work/presence.log
cmp "$p/offline.log" work/presence.log
rustc --edition 2021 -O "$p/presence.rs" -o work/i11359-presence
work/i11359-presence >work/presence-cases.log
cmp "$p/cases.log" work/presence-cases.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Results and limits

43/43 projected cases passed. C denotes child and S denotes skip.
The four ordered alias pairs each reject four injected second tags both
adjacent and across an ignored pair. The trace and drop counter check
that the second value stays unread and ownership ends before return.
Controls include first-child failure, missing, skip error before a field
and successful transfer. Only key tokens and injected results are modeled.
No target execution, Cargo dependencies, compiled comparison, masks,
window registration or gate. Allocator internals, unwind, arbitrary
skipped values, checkpoint contents, certificates and recorded roots
remain open. Next trace truncation after a successfully decoded pair.

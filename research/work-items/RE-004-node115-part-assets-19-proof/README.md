# RE-004 #3908 · Wire quantity placement and cleanup on #115

Worker part-assets-19, assets. Tested base f9da05f51bbdb6ffc24375b003743eac78660f8a.
Linux x86-64 artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static offline evidence only. Changes confined to this packet. No registry,
implementation, vendor or gate edits.

## Question and inputs

Which failures in the scalar formatter have a local cleanup edge?
The dependency-free adapter points to node115-quantity-preparation/lib.rs
(no_std coefficient, scale and prepared words, UnsupportedDomain for bit 63).
Its pdi_range.rs checks streaming PDI arithmetic separately. The latter's
consumer already has part-assets-01 evidence. The adapter tests exercise
both units. The adapter does not implement native panic handling or formatting.
For that boundary replay the independent RE-004-node115-wire-qty-decimal-string
harness, which uses the existing locked rust_decimal 1.36.0 shim and
tikv-jemallocator 0.6.0. The harness converts via i64, unwraps, then
normalizes a scale-eight Decimal and renders it. No adapter ABI inference.

The seed catalogue is empty. The index reports FDE 74193 and the byte
catalogue registers node115-re004-wireqty-assets-41c57f0. Wave 2 relocation
inputs include this row. Its current source hash still matches the unlinked
915 bytes. The 237 instructions span [0x41c57f0,0x41c5b83). All local branch
targets are instruction starts. Exactly 867 bytes agree directly and all 48
differences occupy twelve actual ELF relocation fields.

## Recovered placement and observations

Before comparing caller bytes, verify.py takes the compiler relocations
and computes S + A - P with A = -4. The GOTPCREL names match disjoint
registered helper labels up to the Rust hash where applicable. Each helper
body is digest checked and has one RELATIVE slot in .got. This places
Decimal Display (+2fd), core unwrap_failed (+346 and +36d), and sdallocx
(+387). The dynamic JUMP_SLOT and matching PLT stub place _Unwind_Resume
(+38f). The object Location's own string relocation, length and coordinates
identify one aligned record in .data.rel.ro for l1/src/wire_qty.rs line 29
column 48 (+35d), consistent with node115-assets-site-6482050. Offsets are hex.
The log gives the raw compiler hex, symbols, numeric ELF types (9 GOTPCREL,
4 PLT32, 2 PC32), destinations, helper hashes and linked disassembly.

Coordinator candidates are these six fields (24 differing bytes explained)
and the unique 16-byte .gcc_except_table record at 0x331cd4. No bytes patched.
Six fields (24 bytes) remain open. Two message contents and one alloc
Location suffix match at observed destinations but have 40, 96 and 40
possible copies respectively. Three vtable pointers remain unresolved.

The actual .eh_frame_hdr entry yields FDE 0x1296108. The compiler's complete
LSDA occurs once in the target exception section. Both PC32 fields in the
FDE independently resolve to the expected text start and this LSDA. The
range, augmentation size and 43 bytes after the LSDA pointer agree.
The 68-byte compiler FDE has four trailing zeros beyond the 64-byte linked
record. Length and CIE distance differ. CIE bytes agree outside the personality
field, whose binding remains open. No complete unwind identity claim.

* The first LSDA interval [0x41c5ae1,0x41c5b3a) has action zero and pad
  0x41c5b61. An initial check using the Display call as start failed.
  The range begins ten bytes earlier at the argument LEAs. It includes
  both Display and the formatting unwrap_failed call. The pad saves RAX,
  skips sdallocx if [rsp+8] is zero, then passes the saved value to Resume.
  This is consistent with conditional String cleanup during unwinding.
* The second interval [0x41c5b3a,0x41c5b83) has no pad. The sign test
  branches to 0x41c5b3c for bit 63 set, reaching the integer conversion
  unwrap_failed at 0x41c5b5b outside the cleanup interval. This distinguishes
  the two calls to the same helper. No assertion about production input
  reachability, actual runtime unwinding or whole-node equivalence.

## Replay from repository root

Python with Capstone 5.0.7 and pyelftools 0.32. replay.sh includes exact
offline two-job test and release build commands. Rust 1.95.0 ThinLTO
save-temps retains the measured object. Existing dependency cfg warnings
are on stderr. offline.log contains stdout with test timing removed.

```sh
set -e
p=research/work-items/RE-004-node115-part-assets-19-proof
bash "$p/replay.sh" >work/19check
diff -u "$p/offline.log" work/19check
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Eight unit and four integration tests passed. In-memory single-bit changes
to each predicted field, both FDE pointers and the LSDA landing offset
were rejected by the respective comparisons independently of the file
hash. make doctor passed. make verify authenticated the node but stopped
at verify_packets with Packet file digest mismatch for
src/node115-agent-erase-state/nonce.rs on the unmodified base tree outside
this packet. Repository-wide verification remains open.

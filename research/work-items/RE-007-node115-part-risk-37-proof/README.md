# RE-007 #3916 — question parent and expanded outcome name

Worker part-risk-37, risk at the exchange interface. Linux x86-64 hl-node
#115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f7af0efa5b74dcab057d07570eaa72276c5af13e. ELF virtual addresses,
exclusive ends. Static reads only.

## Change and baseline

The single bin unit src/node115-risk-question-template/src/main.rs previously
stopped at template_name. Its global allocator uses tikv-jemallocator 0.6.0.
The declared indexmap 2.10.0 is unused in this unit. The existing enum's
filler variants remain layout surrogates. Added check_named_outcome,
a borrowed projection and an eight-case test in that unit. Tests import
the existing RE-007-i3916-outcome-name-templates Map and expand sources
through cfg(test). No Cargo or production dependency changes.

The seed list is empty. Current byte-coverage.json records 225/236 raw
bytes equal for 0x3c0c7c0, 11 differences at +60..63, +97..100,
+125..127 decimal within 12 relocation bytes. The original packet's
209 raw figure is historical. The three callers and 0x448e650 have no
registered code rows. The exchange inventory had identified the latter
as a candidate from a string. This packet establishes the question
connection and a bounded behavior. It adds no byte or ownership credit.

## Observations

The verifier reads the indexed .eh_frame FDE pcrel starts and ranges
directly, decodes the complete intervals with Capstone x86-64 and checks
local jump boundaries in the 576-byte helper. See offline.log for raw
instruction hex, addresses and ELF records.

* At +0x16f9 in 0x2c59960, 0x55cfe90 and 0x55d1ff0 (8544 bytes each),
  GOT 0x64e7dd0 resolves to 0x3c0c7c0. Only tag 0x1a2 falls through.
  The three words from rsp+0x18..0x30 move to rsp+0x2d0..0x2e8.
  RCX points there at +0x177a via slot 0x64e7dd8 to 0x448e650.
* Within 0x448e650..0x448e890, RCX becomes r12. Lookup branches through
  0x35bee20 or 0x455c510 converge on the hit path or return 0x191
  with "invalid template id". On hit 0x44e0810 consumes the temporary
  error (registered error drop, 788/842 raw). The record at r13 must
  have qword +0x50 equal to 0x8000000000000001. Length +0x68 must
  equal [r12+16], then imported bcmp compares [+0x60] with [r12+8].
  All three failures share 0x448e746 and the 68-byte parent error.
* Only equality enters 0x448e7ca. A non-0x1a2 result of 0x4491d50
  is copied back at 0x448e831. Otherwise record +8/+16 and the context
  at r14+24 feed 0x4491460 (registered expand, 817/885 raw). Its
  output +16 is saved across conditional deallocation via 0x64df4a0.
  Unsigned length >=26 returns "name too long". Smaller values reach
  0x44917e0 and tag 0x1a2. The limit applies after expansion.

## Inference and limits

Model the distinguished record state as Some(parent) and collapse all
other states to None. Empty and absent parents therefore differ. Defer
lookup, validation and expansion to callbacks. Success means permission
to enter construction. The validator's example error is a test marker.
This leaves the lookup structures, validator rules, final construction,
outer cleanup and real enum layout open. Follow up on 0x4491d50.
Coordinator candidate 0x448e650 has cross-component callers and needs
ownership review and a full implementation before byte registration.

The optimized test instantiation combines two target functions and
includes test instrumentation. Its unmodified object excerpts have
R_X86_64_PLT32 (4) calls to template_name and expand and GOTPCREL (9)
to bcmp, each with addend -4. Zero fields are unlinked. The unsigned
jbe 25 after expansion is equivalent to falling through jae 26 in #115.
No placement, masking, full function identity or runtime claim.

## Replay from root

    p=research/work-items/RE-007-node115-part-risk-37-proof
    python3 "$p/verify.py" > work/risk37-replay.log
    diff -u "$p/offline.log" work/risk37-replay.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

The verifier sets CARGO_BUILD_JOBS=2 and CARGO_TARGET_DIR=work/risk37.
The log includes exact offline locked Cargo commands and versions.
Three tests passed. Cases exercise prefix failure, lookup miss, absent,
different-length and case-mismatched parents, validation precedence,
empty parent with 25 expanded bytes and 25 characters occupying 26 bytes.
The verifier rejects a corrupted .rela.dyn addend and a damaged .rodata
message in memory. It compares six unsigned lengths including 25 and 26.

make doctor passed. make verify authenticated #115 but failed in
tools/verify_packets.py on an unrelated baseline digest mismatch for
../../../tools/node115_lu_bintableinit_caller_6sites.py in
RE-001-node115-lu-bintableinit-caller-6sites (expected bfb3bc89…,
actual b2a27354…). Left unchanged. No full suite or gate claim.

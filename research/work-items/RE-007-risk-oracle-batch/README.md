# RE-007 #3916 · Which mark value reaches the reference oracle?

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 6c7e8e3fb0. One complete **unmatched** FDE at ELF VA
[0x38bb870,0x38bbd6c), file [0x38ba870,0x38bad6c).
The independent [Rust probe](batch.rs) produces 1,113 bytes against
1,276. No aligned comparison, masks or gate credit for this function.

## Observations

The [Location edge](../RE-001-node115-loc-edge-38bbcd0/) selects
l1/src/clearinghouse/oracle/oracle.rs:335:25. The [offline trace](offline.log)
rechecks the string, line, column, RELATIVE addends, FDE and all nine calls.
Two callers at 0x2d194e5 and 0x5180f32 use slot 0x64e8080. Both stage
12 bytes through RDX and pass a pointer to three copied words on the stack.
These are examples, with no claim of exhaustive caller coverage.

* 0x38bb8dd..0x38bb9f9 iterates tags 0, 1, 2 over three adjacent 24-byte
  vectors at R8. Elements have a full 64-bit index and a second word.
  Tag 1 skips a full-index hit in the map at receiver +0x130. The tree
  tests unsigned keys, length +0xba and children +0xc0. The other branch
  calls 0x45547e0 and skips a zero result tag.
* 0x38bbaa2..0x38bbac9 computes the remainder modulo 10,000 and skips
  indices outside the receiver's first vector. The verifier checks that
  the multiplier times 10,000 exceeds or equals 2^75 by so little that
  the quotient error for every u64 is below 1/10,000. The floor is exact.
* Rows are 96 bytes. The prior word comes from +0, +32 or +64 by tag.
  All three use **+32** for scaling. JS at 0x38bbb06 and JNS at 0x38bbb39
  exclude a high-bit-set mark. JAE at 0x38bbb15 checks the local index
  against the separate length. Signed IMUL at 0x38bbb1e and SETNO form
  the payload and presence bit. An invalid scale input suppresses this
  optional value while retaining the evaluation call.
* At 0x38bbbae the receiver advances 24 bytes. The request starting at
  RSP+0x48 contains presence and product at +0/+8, tag one and list byte
  at +16/+17, full index +24, prior +32, R9 +40, incoming word +48,
  12 copied bytes +56 and a flag +68. The
  [callee](../RE-007-risk-oracle-margin-deviation/) forwards the optional
  signed value to 0x433d930. The payload when absent is unspecified.
* AL=2 loops immediately. AL=0 skips insertion but still considers DL.
  The insertion path compares index then selector and skips equal keys.
  It calls 0x370c9e0 on vacancy. At 0x38bbcae..0x38bbcbc DL=12 preserves
  the previous status, otherwise DL replaces it. Only a final value other
  than 12 reaches 0x4524e40 via slot 0x64e4ea8 with the Location.
* The 24-byte result goes to the original RDI. Both exit paths release
  nonzero capacity times eight through slot 0x64df4a0. Cleanup calls
  0x38edac0, then resumes unwinding via 0x63f0a50. The terminal indirect
  call through 0x64df4c0 is consistent with panic during cleanup.

## Interpretation and limits

Spot, Mark and ExternalPerp follow the [OracleKind display order](../RE-007-node115-price-retention-messages/).
Key names, BTreeSet, signed scale vector, time and policy names are
inferred. The probe models only accessed fields. Amounts are stored
integer words, with no decimal conversion between IMUL and evaluation.
Physical units, scale provenance, map payload type and the complete
receiver layout remain open. The evaluator and notification are opaque
Rust ABI declarations with synthetic responses only in tests. The
track_caller annotation models the argument shape. The probe's source
Location differs. No actual notification or target code runs.

The [records](records.json) retain both CFI tables and object RELAs.
The probe calls a separate 456-byte BTreeMap insertion, while the target
inlines its search. The alternate cold-callsite threshold and import limit
expose insert_entry but leave search_tree out of line. Iterator setup,
stack spills, block ordering and CFI differ. LSDA, final linkage, callee
identity, relocation placement, data and whole ELF equivalence remain open.
No explicit vtable dispatch was identified in this range.

The three dependency comparisons below come from the same build and
already have registry entries. No additional registration. The diagnostic
mask covers exactly four bytes per listed object RELA with addend -4.
All residual offsets are retained. Helper CFI and data identity are unchecked.

| VA | Candidate | Raw equal | Outside six RELAs |
| --- | --- | ---: | ---: |
| 0x45547e0 | deque binary search | 289/289 | no relocations |
| 0x370c9e0 | vacant insertion | 243/267 | 243/243 |
| 0x38edac0 | map drop | 811/849 | 811/825 |

## Reproduce

Run at repository root on Linux x86-64 with rustc and cargo 1.95.0.
The log records Python, Capstone, pyelftools, binutils and compiler versions.
The verifier uses the existing locked offline spot-keyed-refresh graph
for tikv-jemallocator 0.6.0. It builds in work/, inspects pre-link
ThinLTO objects with the linker disabled, and executes only the two
independent Rust tests. Full compiler options are in verify.py.

```sh
p=research/work-items/RE-007-risk-oracle-batch
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" >work/oracle-batch.log
cmp "$p/offline.log" work/oracle-batch.log
python3 -B "$p/register.py"
```

Controls include signed extrema, absent scale, negative multiplier,
overflow, both map arms, duplicate insertion, missing rows, empty batches,
and status retention. The verifier rejects seven route mutations,
nine call changes, a displaced Location and truncation. A wrapping Rust
variant loses SETNO. Next isolate which codegen partition permits both
tree search and insert wrapper inlining while retaining vacant insertion.

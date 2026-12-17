# RE-004 #3908 — PDI range collection and its consumer on node #115

Linux x86-64, base `b7afab26968638c5f50e58fd5f8796fe725a398a`.
Input `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Question and result

Does the previously source-cited 312-byte FDE at 0x22b3160 actually produce
perpetual IDs, and what binds its allocation, arithmetic, cleanup and use?
The live `src/node115-assets/src/pdi.rs` describes the scalar encoding. The
new independent Rust specimen reproduces the vector loop, including both
checked operations. Two target callers and a downstream quotient calculation
support the PDI interpretation independently of the path. This resolves
ownership and immediate call destinations for one mapped lead. Identity stays
open.

## Offline replay

From the checkout root with the existing #115 FDE index, Python 3, pyelftools,
Capstone 5.0.7 and rustc 1.95.0 on Linux x86-64, run

```sh
p=research/work-items/RE-004-node115-whole-assets-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" >work/whole-assets-replay.log
diff -u "$p/offline.log" work/whole-assets-replay.log
```

The first count line follows the checkout catalogue and can change on later
revisions. The verifier invokes
`rustc +1.95.0 --crate-type cdylib -O -C overflow-checks=yes -C lto=thin -C save-temps <absolute-packet-path>/pdi.rs`
in a new directory under work and reads the post-LTO object. No target or
generated library runs. The allocator declarations model the observed ABI.
External jemalloc symbols remain unresolved in this compile-only specimen.
Taking the function address retains the Rust return ABI. A direct private
call in an earlier experiment produced 309 bytes and elided the return
pointer move. A plain optimized object without ThinLTO retained the allocation
shim. Neither was a match.

## Target observations

* The verifier reads PC-relative FDE extents from .eh_frame and decodes the
  four bodies from their starts. Calls at 0x2913ee4 and 0x2be0874 receive
  triples (pointer, zero, end). The first loads end from pointer+16. The
  second takes end from a stack slot. Its provenance is unresolved.
* In the producer, capacity derives from saturating end minus start. The
  zero-size path uses pointer 8. For each index it multiplies the qword at
  pointer+80 by 10000, branches on overflow, adds the index and branches on
  unsigned wrap. Both error edges use the relocated Location at 0x64443f0,
  l1/src/asset/pdi.rs line 32 column 14. Distinct helper strings identify
  multiply and add. No local-index bound of 10000 is enforced here.
* The first caller reads output+8 and output+16 as a base and count, advances
  by eight through the array and calls 0x2bee760 with each word in RSI.
  That FDE computes floor(n/10000), checks it against [RDI+0x7d0] and scales
  by 0x510 with a base from [RDI+0x7c8]. For the observed multiplier M,
  10000 M = 2^75 + 432. Since 432 n < 2^75 for every u64, the extra
  fractional contribution is less than 1/10000 and cannot change the floor.
  Recovering the original PDI requires local < 10000. The row type and
  original closure type remain inferred.
* Nine object fields correspond to six GOT calls, two Location LEAs and
  one PLT call. The log identifies five distinct raw-equal catalogue bodies
  by digest and extent, including both uses of handle_error. The PLT stub
  resolves through JUMP_SLOT to _Unwind_Resume. The target LSDA covers
  offsets [231,259) with cleanup at +278, where nonzero capacity triggers
  sized deallocation before resume. No transitive allocator or runtime
  equivalence is claimed.

## Comparison limits and coordinator handoff

233/312 raw bytes equal. Three instruction-aligned fragments agree outside
the object's four-byte PC-relative relocation fields. The first covers
[0x22b3160,0x22b31b6), the second [0x22b31f0,0x22b3226) is 54 bytes raw
equal, and the last covers [0x22b3228,0x22b3298). Together these contain
220 equal non-relocation bytes and 32 relocation bytes. They are partial
comparison candidates only. No complete FDE is ready for registration.

The remaining 60 bytes include [0x56,0x90) relative to entry, with a
different spill schedule, malloc field at +0x62 versus target +0x61 and
different alignment padding, plus the two-byte branch at +0xc6. The verifier
tracks the live values across the call assuming SysV callee saves, checks the
null edge and checks that the shifted branch reaches the same input load.
This is a local dataflow check. None of those 60 bytes receives comparison
credit. Corrupting the stride and redirecting multiply overflow to the valid
add helper both fail after the initial ELF hash check.

At the tested base, 511 mapped extents intersect 406 qualified assets windows
and three sibling-only windows. 102 lack an exact qualified window. Another
70 assets windows lie outside that inventory. These are set differences,
not an ownership denominator. Bracketed candidates still require attribution,
and additional windows and outbound callees need reconciliation. Neither
caller nor the consumer has been reconstructed here. No registry, source
crate, generated catalogue or gate changed.

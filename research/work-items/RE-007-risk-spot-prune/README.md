# RE-007 #3916 · Spot user cleanup at 0x3bf6520

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference b63d786729. The [inventory](../RE-007-node115-risk-mapped-inventory/inventory.tsv)
brackets this FDE without a comparison. What state does it prune and which keys
does it remove?

## Reproduce

Linux x86-64, rustc and cargo 1.95.0, GNU binutils 2.42, Python with pyelftools
0.33 and Capstone 5.0.7. Run at the repository root. Only independent tests
execute. [Build flags](build.sh) use the existing locked offline keyed-refresh
dependencies including indexmap 2.7.1 and tikv-jemallocator 0.6.0.

```sh
p=research/work-items/RE-007-risk-spot-prune
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py"
t=artifacts/node/115/hl-node
objdump -dw -Mintel --start-address=0x3bf6520 --stop-address=0x3bf6945 "$t" | sed 's/ <.*//' >work/prune.asm
cmp work/prune.asm "$p/target.asm"
for pair in '3914f90 391525a' '3ce9c80 3ce9ff7' '454f6f0 454f7c0' '38777b0 3877930' '3d22800 3d22860' '3c6d7b0 3c6d93a' '4715d00 4715f26' '3ed5de0 3ed61fb' '46dc2d0 46dc399'; do
  set -- $pair
  objdump -dw -Mintel --start-address=0x$1 --stop-address=0x$2 "$t"
done
```

## Evidence

[Disassembly](target.asm) covers the entire .eh_frame FDE at ELF VA
[0x3bf6520,0x3bf6945), file [0x3bf5520,0x3bf5945). GOT 0x64e7910
points here. Calls at 0x2be44ff, 0x54aeca3 and 0x54bb52f pass a receiver
adjusted by +0x80. Its map at +0x370, entries at +0x378, count at +0x3a0
and 20-byte keys agree with [the spot keyed refresh](../RE-007-node115-risk-spot-keyed-refresh/README.md).
This and the common caller adjustment support spot ownership.

* At 0x3bf6560 the entries slice and a reference to the second argument go
  to 0x3c6d7b0. The call path through 0x3d9e390 and 0x3ebfb40 reaches
  0x3914f90. The latter walks 112-byte buckets. At 0x391501b it calls
  0x3ce9c80 on each value **before** checking context membership.
* For the first map, 0x454f717..0x454f742 tests the OR of the words at
  +8 and +16 of each 32-byte deque row. The tree analogue 0x3877828
  uses +0x60 and +0x68 with stride 24. Both take the removal path
  on zero. At 0x3ce9ebc a tree with fewer than 32 survivors is converted
  back to a deque. The third value word does not participate in that test.
* At 0x3915020 the first length must be zero. At 0x391504f the map at
  +32 is compared with [0,8,0,0] via 0x3d22800, which tests length first.
  The words at +64 and +72 must OR to zero. A context of length zero
  skips the key. Otherwise the code scans 0x510-byte records for a match
  to the bucket key at +88. A singleton compares 20 bytes directly at
  entry+128. Multiple entries (stride 0x98 at 0x3ee67cb) use 0x4717440 and 0x3ee6740. A hit takes
  0x3915143 and appends that key once. The sort and length split at
  0x3c6d83b lead to deque storage through 64 keys and a tree above it.
* At 0x3bf6573 the program passes selected and original counts to GOT
  0x64e95e8. Its destination 0x46dc2d0 compares the former to 20,000.
  Deque iteration wraps at capacity. Tree iteration calls 0x39094e0.
  At 0x3bf66eb the code calls 0x4715d00. That helper checks the singleton
  key directly. On the hashed path 0x3ed5de0 decrements the count
  at +48, saves the indexed row and moves the last 112-byte bucket into
  its slot (0x3ed5f2a..0x3ed5f7d). This supports swap removal.
* The missing-value niche 2^63+1 returns to the loop at 0x3bf6703.
  A hit drops two maps with deque strides 32 and 24 or tree consumers
  0x3905a40 and 0x390e190. The key container frees with stride 20.
  Target unwind paths include 0x46ee9d0, 0x3d0f040 and 0x3d02c90.

## Implementation and comparison

[Independent Rust](../../../src/node115-risk-spot-prune/main.rs) models the
selection with Rayon 1.10.0. Field names, nested types, ordering and context layout
are inferences. The reporting call is an opaque boundary. Extra consuming
iterations supply call context for the shared tree helpers. The default
single-unit experiments either outlined State drop or inlined the inner
tree traversal. The latter had LLVM inline cost 490 and local hot threshold
525. Setting that threshold to 350 with 16 codegen units keeps all four
tree calls visible.

[Offline output](offline.log) and [records](records.json) retain the whole
source symbol and real object relocations. Two fresh builds share the locked
dependency cache. One unmatched extent, zero raw or relocation-qualified
functions. Source 1,103 bytes, 223 instructions, 16 calls. Target 1,061 bytes,
224 instructions, 17 calls. Source reserves 0x168 stack bytes versus 0x118.
Both have 16 CFI rows. The [source CFI](source-cfi.txt) has CFA rsp+416
at +0x11, versus rsp+336 in the target. The source has two
panic-in-cleanup calls versus three. No alignment, masks, padding
or credit. Negative controls change the selection, removal and final cleanup
destinations and shift the FDE start. Rust tests cover both thresholds,
a last-byte key difference, nonzero fields, empty context, later membership,
misses, swap order and cleanup before filtering.

## Limits

The tests exercise the reconstruction only. No financial units are inferred.
No claim of full parallel collector, helper, reporting, data, vtable, unwind
or ELF identity. No gate change. Next isolate the selected-set drop in a
separate codegen unit and check whether its unwind edge restores the third
cleanup call and stack reuse.

## RE-007 #3916 · Offline replay at two checkout roots

On b911b79cf6, rustc 1.95.0 reproduced the saved function bytes but
a direct `records.json` comparison failed. Two offline builds per root
isolated the report drift to compiler disambiguators at six PLT32 fields.
The [object checks](../RE-007-risk-spot-price-route/spot_object_witness.py) require the exact E8 call encoding,
-4 addend, symbol stem, unique function definition, helper code and
outgoing relocation evidence before restoring a name ending in a copy.
Repeated symbols must map one to one. The entire restored JSON must
match the archived digest and file. [Replay log](replay.log) records
both fresh report hashes and names plus corruption controls.

The +83 select and +478 remove calls resolve to 509-byte and 5-byte
helpers. The latter jumps to a 977-byte `swap_remove`. The former uses a
753-byte `par_extend`. Their emitted bytes are pinned too. For `dying_next`
the Rust names stay exact. Only the common decimal LLVM suffix varies
at +393, +679, +919 and +999, with +393 repeated at +999. Two bodies
are 938 bytes but have different digests, and the third is 958 bytes.
Their panic locations resolve to the same 24-byte records and filename.
The 1103 vs 1061 byte mismatch and different CFA rows remain. No mask,
alignment or qualification change.

These helper fingerprints compare current source objects across roots.
The original packet retained the caller and report, not the old helper
objects. They do not establish target helper identity or add gate credit.

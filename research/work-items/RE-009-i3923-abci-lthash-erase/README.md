# RE-009 #3923 · LtHash deletion and replacement callers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `e1e6e4872834128cc54bb93a5506454a81153a77`.
Static analysis only. No capture or probe was run.

## Question

Can the complete callers, including lookup failures and cleanup, be
reproduced from Rust? The [ABCI inventory](../RE-009-node115-abci-mapped-inventory/inventory.tsv)
labels the two single-key deletion functions as serialization helpers. Both also
update the checkpoint and call a mutation helper. The allocation to
ABCI follows that inventory and the arithmetic in
`src/node115-abci/src/lt_hash.rs`. The EVM account and storage callers
share these functions. No first-party panic Location proves a crate name.

## Observations

Original ELF VAs, ends exclusive. Every start is in .text with a matching
unwind index entry and decoded FDE. The first three rows are distinct
full-function matches outside compiler relocations. None is raw-equal.

| FDE | Probe | Raw equal | Outside relocation fields | Registration |
| --- | --- | ---: | ---: | --- |
| 0x3c27a20..0x3c27b98 | remove_slot | 360/376 | 356/356 | 376 B |
| 0x3c27ba0..0x3c27d08 | remove_account | 344/360 | 340/340 | 360 B |
| 0x3c27d10..0x3c27f22 | remove_batch | 499/530 | 494/494 | 530 B |
| 0x3c287d0..0x3c28a81 | update | 634/689 | no shared mask | none |

The verifier decodes incoming calls from FDEs 0x38c2a40, 0x38c3240 and
0x434d2c0. The fourteen checked sites, outgoing calls and indirect cleanups
are in [offline.log](offline.log). This is a selected set of xrefs.

* Both single-key deletions copy the key (56 or 20 bytes) and pass the context at
  +0x20 to 0x3d48700 or 0x3d48970. Tag zero takes 0x3c27ab5 or
  0x3c27c23 and returns false without calling erase. Tag one passes
  the original key and a reference into the result at +8 to the element
  encoder 0x3c29370 or 0x3c29090. The counters at +0x8f8/+0x900 decrease
  with unsigned saturation by one and by the Vec length. After 0x36c6100
  the loop at 0x3c27b10 or 0x3c27c80 swaps each 16-bit lane before and
  after wrapping subtraction, starting at +0xf8 and covering 0x400 lanes.
* Tag two skips both counter and lane changes. The nested tag below two
  skips cleanup, two dispatches through the first table entry at
  0x3c27b94 or 0x3c27d04, and the owned-buffer arms free only nonzero
  capacities via GOT 0x64df4a0 (RELATIVE to 0x635de30). On normal
  return these paths join the ordinary presence path at 0x3c27b72 or
  0x3c27ce2. The calls to 0x3d4c6a0 and 0x3d4c310 precede a true return.
* In the batch case 0x3d4a1f0 supplies the row buffer and a separate
  status. The dispatch at 0x3c27d74 cleans up the status before iteration.
  For every 96-byte row, a zero tag at +56 selects the 32-byte payload at
  +64 and a copy of the 56-byte key. Only these rows reach the encoder,
  XOF and subtraction loop at 0x3c27e60. All rows go to the consuming
  iterator passed to 0x3d4c440. The return is the original length,
  independent of how many elements were subtracted. The [storage key
  analysis](../RE-009-node115-whole-storage-proof/README.md) binds that
  helper to deletion. Its exact iterator type remains inferred.
* The update's equal-value exit at 0x3c288a6 skips all mutations.
  Both the zero branch and returning error cleanup reach 0x3c2896c,
  bypassing subtraction but retaining the addition and 0x3d49270 call.

## Inferences and limits

The absent, found and error labels follow the
[read-tag analysis](../RE-011-node115-state-read-callers/README.md).
Only sub-tags 3 and 4 were established for errors from those reads.
The other destruction paths are present in code, with unknown reachability.
The [account](../RE-011-node115-account-checkpoint-remove/README.md)
and [slot](../RE-011-node115-storage-slot-lthash-update/README.md)
packets identify the element formats. The common expansion role follows
the [XOF analysis](../RE-009-node115-lthash-homomorphic-and-hardfork-version/README.md).

[probe.rs](probe.rs) uses opaque carriers with the observed widths,
a Result of Option, and a five-arm cleanup model. The two owned variants
model equivalent drops. Their exact types, the dynamic table and destructor,
the extent of the DB handle and the complete parent layout remain unknown.
The direct Rust forwarding boundaries preserve local call linkage. Their
external implementations, transitive helpers, mutation effects, final
link placement and full ELF identity are outside this comparison.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0
(59807616e), Python 3.12, pyelftools 0.33 and Capstone 5.0.7.

```sh
p=research/work-items/RE-009-i3923-abci-lthash-erase
python3 -B "$p/check_lt.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3c27a20 --stop-address=0x3c28a81 artifacts/node/115/hl-node
```

Initial registration used `python3 -B "$p/check_lt.py" --register` followed
by `make catalogue`. The script builds twice in separate temporary directories
using the pinned allocator prefix from the [root drop probe](../RE-009-node115-abci-root-node-drop/probe.rs).
It requires identical objects, a complete STT_FUNC per section, and checks
the target and source unwind data. FDE comparison excludes length, CIE distance,
initial PC and trailing zero padding. Only the batch caller has an LSDA.
Its FDE also excludes the LSDA pointer at [17,21), and the CIE comparison
excludes its personality field at [19,23). The LSDA bytes match directly.
The verifier checks the personality slot, unwind import and cleanup panic
GOT target. Transitive unwind behavior remains open. [records.json](records.json) preserves both
frames, hashes, raw differences and every compiler relocation.
[objects.bin](objects.bin) holds the unmodified compiler sections in table order.

The two single-key comparisons each mask four PLT32 calls and one GOTPCREL
operand. Batch masks six PLT32 calls, two GOTPCREL calls and a PC32
table reference. The six signed offsets at 0x7b3784 select the same
function-relative targets as the object table relocations after subtracting
their field offsets. All code fields are four bytes with addend -4. Decoded external operands must
agree with those offsets and roles. Controls reject truncation, entry and
packed subtraction mutations. Each masked one-bit change survives the byte
mask and fails destination comparison.

The update probe emits one cmovb where the target has two cmovae around
the counter store at 0x3c289a4. Its second expansion displacement is at
+0x1eb versus native +0x1ef. Alignment before 0x3c289d0 restores the
same extent. Its seven calls are paired only by order and role. The raw
comparison uses no masks. Next, resolve the saturation code generation
and compare the update again. No gate change.

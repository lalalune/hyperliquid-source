# RE-012 #3921 | Vault ring to summary collector

Info API, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working and reference revision 71b33259b99042be8cf37b15a3cab7c5a37f7799.
Only ring-handoff changes. Previously populated-refresh covered the tree.
This checks the other representation at both direct calls.

## Reproduce

From repository root, Python 3.12.3 and rustc 1.95.0 (59807616e).
Two independent optimized standalone std builds with default linker.
Only the Rust fixture runs natively. Reuses the sibling offline interpreter.

```bash
p=research/work-items/RE-012-node115-vault-summaries-cache-read/ring-handoff
bash "$p/run.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence and results

- Change types include non-ui.
- Runtime logs in offline.log include ELF FDE hashes, first occurrence
  of each interpreted edge with original bytes and destination VA, and
  SHA-256 over ordered ten-word little-endian collector arguments.
- Proof of change covers fragments from 0x2a58136 and 0x2a5824b
  through calls at 0x2a5837c and 0x2a58621 into 0x2382fa0.
  NEG of table +0x1588 branches on no overflow for tested capacities.
  The remaining words at +0x1590/98/a0 act as base, head and count.
  Empty input canonicalizes all four pointers to base. Otherwise the
  first slice ends at the earlier of allocation end and logical end.
  Tag 2 precedes four pointers, zero, repeated first end and base,
  second length and table pointer. Output offsets differ (+16/+192).
- Test results per build cover 909/909 cases per call, including 380
  wrapped, every valid head and length at eleven capacities including
  zero. Rust rotates a full VecDeque of physical indices then truncates
  and uses as_slices. Six independent 208 to 207 stride mutations fail
  the argument comparison. An initial control address 0x2a585cc read
  zero and failed preflight. The immediate begins at 0x2a585cb.

VecDeque and timing labels are inferences. Synthetic valid layouts only.
No masks, binary identity, whole function, timing helper, allocation,
registration or progress gate claim. Next verify the collector crossing
from the first slice into the second and publishing the resulting cache.

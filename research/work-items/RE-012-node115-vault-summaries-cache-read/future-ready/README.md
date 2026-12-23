# RE-012 #3921 | Does the ready future return the selected cache vector intact?

Info API, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base 4bf2314c4a452293b46693e4a3dc45a74be39fde.
Only this directory changes. Previously the payload replay supplied a
closure and read the payload result directly. This comparison starts
with the future's request and inspects its caller's output.

## Reproduce

Use Linux x86-64, Python 3.12.3, GNU objdump 2.42, rustc 1.95.0
(59807616e). From the repository root run the two locked offline release
builds of src/node115-info-vault-summaries-select as specified in
[the tree packet](../parent-tree-read/README.md), then run

```bash
set -e
p=research/work-items/RE-012-node115-vault-summaries-cache-read/future-ready
bash "$p/run.sh"
for spec in '6ff 704' 'eb0 ec5'; do
  set -- $spec
  objdump -d -Mintel --start-address=0x29bb$1 --stop-address=0x29bb$2 artifacts/node/115/hl-node
done | sed 's/ <.*//;s/[[:space:]]*$//' | cmp - "$p/wrapper.txt"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

ELF VAs, exact FDE hashes in offline.log. Raw bytes in
../disassembly.llvm.txt, ../payload-iterator/{alternate,return}.txt
and wrapper.txt. From 0x2969340 state zero uses the relative jump table
at 0x5fff38. The two overlapping copies up to 0x2969382 preserve all
21 bytes at future +0x26. With synthetic equal counts at 0x29694b4,
the branch reaches 0x2969615. A supplied packed clock result at
0x296961e feeds the cutoff calculation. At 0x296973e the wrapper
receives a stack closure with cache, copied request, cutoff and label
descriptor. A zero tracking byte at cache +0x150 selects the call at
0x29bb6fa. Both payload variants from the preceding packet run here
with their actual caller stack. The jump at 0x29bb6ff returns through
0x29bbeb0. The 24 bytes staged before unlock agree at future stack +0x60
and at the caller destination. The future writes state 1 at +0x25
and restores the entry stack pointer before ret at 0x2969768.

- Change types: non-ui
- Test results: 15/15 Rust comparisons per payload path per build across
  five clocks and three leader choices. Five count branches checked,
  including both mismatch directions. No refresh result inferred.
- Proof of change: the two actual calls and returns link the synthetic
  six-parent cache to the future output. Mutating the overlapping tail,
  captured leader pointer, returned length source or state byte fails.
- Runtime logs: offline.log records call VA, case, cutoff, length,
  capacity and full result line SHA-256 without newline, then branch
  destinations and actual versus expected control values.

The independent Rust oracle is ../builder-selection/batch.rs. It covers
selected fields, child ordering, counts and capacity. State and pointer
checks are static observations. No normalization or new window requested.
Only Rust executes natively. Equity, allocation and memcpy remain stubbed.
Count retrieval, scheduling, lock operations, payload path choice and
instrumentation are omitted. No completion gate or wire claim. Next
follow the cache length payload into the count comparison.

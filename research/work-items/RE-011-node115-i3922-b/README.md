# RE-011 #3922 | Can a response encoder supply an extension map to drop?

Non-UI, evm-rpc. Linux x86-64 node #115 only, artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Initial main bf0aa906413e5f939677e90712503e713629347f.
The supplied lalalune acceptance issue remains valid. Identity is false.
The checklist predates six registered wrapper windows (paired-request-polls,
call-request-poll and jsonrpsee-server-glue). The 156-window evm-rpc component
still lacks the estimateGas and getLogs polls at that revision.

## Replay from root

Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, rustc +1.95.0
(59807616e), GNU objdump 2.42 for initial inspection. Requires existing
work/index/node-115-fde.tsv. Only the independent Rust model runs.

```sh
set -eu
p=research/work-items/RE-011-node115-i3922-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/replay.py" > work/i3922-b-recheck.log
diff -u "$p/offline.log" work/i3922-b-recheck.log
```

Replay builds with `rustc +1.95.0 -O research/work-items/RE-011-node115-i3922-b/model.rs -o work/i3922-b-model`.
Baseline make doctor completed. make verify passed artifact and import checks
then stopped on the existing tools/elf_index.py packet digest mismatch.

## Observed call and return flow

Earlier paired-request-polls leaves the encoder and extension map open.
Identity batch 7 describes moving original extensions for other polls.
The new result connects six encoder CFGs to eight actual guard sites and
distinguishes the map tested from the map returned. offline.log lists
exclusive FDE ends, call PCs, stack result bases, store pairs and returns.

* Both transaction-by-block-and-index polls call 0x22d5be0. Both block
  polls call 0x22d0ca0. EstimateGas, getLogs, call and feeHistory use
  0x22d02d0, 0x22d34a0, 0x22d7030 and 0x22d7a70 respectively.
* Each encoder has three distinct pairs of output stores reaching its
  normal return. All clear the qword at +40 and byte at +48. For example
  getLogs passes rsp+0x3a0 at call 0x2d07a3f. The three clears of +40
  are 0x22d37dd, 0x22d396d and 0x22d3a6b, reaching 0x22d3b0c.
* Thus the caller's R14 test skips 0x2f19d90 (catalogue
  node115-unmined-w19-2f19d90, hashbrown RawTable drop) and the 32-byte
  free via slot 0x64df4a0 on these returns. The five leading words and
  trailing byte flow through. Output +40 instead comes from frame +56,
  even when that input is nonzero. Extension ownership is inferred from
  the earlier poll bindings and map destructor. No payload type assumed.

## Method and limits

The worklist follows both conditional successors, eight signed relative
entries per local switch (assumed valid discriminants 0..7), direct jumps
and call fallthrough. It tracks RDI aliases through register moves and
stack spills, recording scalar clears. Assumes SysV preservation, stable
spill slots, no hidden overlapping writes or callee mutation of the
output after initialization. No unwind or invalid-tag claim. Caller MOV
tracking uses distinct low-word provenance labels 1..5 and 56 for the
incoming handle, plus a null case. Rust models the resulting projection.
In-memory corruption of one feeHistory clear and a shift of its guard
load to the fifth payload word independently fail the checks.

No captured execution, byte comparison, masks or candidate windows.
Encoding contents, other paths, full poll builds, relocation and unwind
identity remain outside this result. No gate changes.

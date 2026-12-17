# RE-009 #3923 · Daily checkpoint maintenance and the argument cache

ABCI, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
[Baseline](before.log) at 411c3643f. The [dispatcher comparison](../RE-009-node115-abci-maintenance-identity/README.md)
left the lazy value open. [RE-005](../RE-005-node115-build-mode-arg-selection/README.md)
identified the argument-derived string independently. The new result is
where that value can affect daily maintenance, including after an archive error.

## Evidence

[Offline record](after.log), linked ELF VAs. In the three full FDE ranges in
before.log, the six direct RIP references to 0x64f01c0 through 0x64f01db
split evenly between the dispatcher and prune. Each reads the state, takes
the cell address and takes the state address. Neither reads the string fields.

* 0x4d98cab calls 0x38c40f0. Zero minus the returned first qword overflows
  only for INT64_MIN. JNO takes success to 0x4d98df6, which moves the
  vector to RSP. The force precedes even the empty check at 0x4d98e21.
  State zero at 0x4d98e09 and normal cold return at 0x4d98f23 converge at
  0x4d98e17 on that vector, then drop it and pass RBX to prune.
* The error handler jumps directly to 0x4d98e7a. **Only the outer force
  is success-only.** Either route calls 0x38c56f0. If its collector
  0x3d5dca0 returns at 0x38c6163, prune tests the same state. Its cold
  return rejoins at 0x38c617a on the collector output at RSP+0x60.
  Thus an archive error can still lead to this force. After a successful
  outer force the second test should see completed under ordinary
  [Once semantics](../RE-005-node115-lu-lazylock-value/README.md).
* Both cold paths pass a nested pointer to 0x64f01c0, state +24, ESI 1,
  RCX 0x63fe250 and the once.rs location. 0x5c87d50 dispatches at
  0x5c87e44 through table **+32**, relocated to 0x155fd80. This shim
  calls through the cell into a separate return buffer and replaces all
  24 bytes. The cell's RELATIVE addend 0x1568de0 leads to the process
  argument cells via 0x5c9a530, iterator next via 0x5caa830 and a
  build_mode.rs:28:13 assertion. The archive vector is outside this input.
* Counterexample to attribution by table alone: archive creator guards
  0x38c451d and 0x38c467c share the same table and location but pass
  **0x64f0190**, relocated to 0x15689d0. Both reload 16 bytes at +8
  beside the existing-tar and no-checkpoints diagnostics. Those reads
  cannot establish a use of the argument string.
* [Prior LSDA rows](../RE-015-evm-prune-policy-115/exception-sites.tsv)
  tie the two cold calls to different live results. On unwind 0x4d98f28
  passes RSP to 0x4df96b0 (24-byte stride) before task release, bypassing
  prune. 0x38c64bf passes RSP+0x60 to 0x38eb3a0 (32-byte stride) before
  further cleanup. Both use slot 0x64df4a0.

## Replay and limits

From root after `make index fde-index`, Python 3.12.3 and GNU binutils
2.42. The script reads RELATIVE records, disassembles the three indexed
ranges plus selected helper spans, and decodes two ULEB cleanup entries.
LSDA and rodata use file offsets equal to VA. Subtract 0x2000 for
data.rel.ro and 0x3000 for data. Diagnostic text excerpts stop at the
visible phrase, without inferring native length from neighboring bytes.

```sh
set -eo pipefail
p=research/work-items/RE-009-node115-maintenance-argument-cache
b=artifacts/node/115/hl-node
{ git rev-parse 411c3643f; sha256sum "$b"
  grep -o 'The precise meaning.*open\.' research/work-items/RE-009-node115-abci-maintenance-identity/README.md
  grep -E '^0x(4d98c40|38c40f0|38c56f0)\b' work/index/node-115-fde.tsv
} | diff - "$p/before.log"
python3 "$p/check.py" | diff - "$p/after.log"
python3 -O "$p/check.py" | diff - "$p/after.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Seven post-authentication controls alter decoded references, relocation
targets or landing bytes. All rejected. The observed effect is ensuring
initialization with possible unwind. No direct string-dependent decision
is visible here. Source expression, logging intent, indirect consumers
and whether the cold paths run remain open. Next trace upstream forces
before the maintenance task is scheduled. Static evidence only, no build,
runtime, comparison masks, ownership or gate change.

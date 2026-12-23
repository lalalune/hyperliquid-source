# RE-012 #3921 | Live vault count from the table to the refresh decision

Info API, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base 9581d701dd22e7a6789c012794f3c3331f2fc7e2.
Only this directory changes. The count-return comparison supplied RDX
and skipped destruction. This replay supplies two independent memory
fixtures and follows the ready path from the initial future state through
the comparison, including the real poll and drop targets.

## Reproduce

Linux x86-64, Python 3.12.3, GNU objdump 2.42, rustc 1.95.0
(59807616e). Run from the root with the info-api lockfile.

```bash
p=research/work-items/RE-012-node115-vault-summaries-cache-read/live-count-poll
bash "$p/run.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

offline.log contains ELF VA bounds and whole FDE hashes, six relative
relocation addends and the 6/6 zero-state-reader trace from 0x2969382
(instruction VA, bytes, interpreter operation, next VA). The initialization
prefix is in ../disassembly.llvm.txt. The return side uses the checked
reader in ../count-return.

The calls at 0x29693ed and 0x297ec93 use +24 in vtables 0x6442ed0
and 0x6442c20. The inner poll passes state and the num_vaults descriptor
via 0x29d7770 to 0x2a366a0. From state +0xb00 the payload follows
a pointer and reads +0x15a0. RAX becomes RDX at 0x29797c6.
The boxed poll saves that result in R14 across the one-byte drop at
0x29ec2e0 and deallocation. Its ready tag at +41 causes the outer
drop at 0x29ecf10 to skip recursive cleanup. R12 preserves the live
count across this drop and the subsequent cache read.

- Change types: non-ui
- Test results: 50/50 per build against the existing Rust refresh
  callback, including 32-bit aliases, zero and adjacent counts. The
  preceding packet's 75/75 per build also replayed.
- Proof of change: checks both restored locks, stack, ready tags,
  allocation sizes 48 then 32 and reverse release order. Released
  storage is overwritten. Changing the table field, either RDX
  transfer, the boxed tag or the R12 save fails.
- Runtime logs: offline.log branch rows give cached count, live count,
  Rust callback count, initial state lock word and branch destination.
  The cache has one preexisting reader. Extreme live lengths test
  register transport only.

The static interpreter models both byte-checked XADD operations without
contention. Allocation, deallocation and timer calls are synthetic.
Tracking is off, both +0x128 fields are 1000000000 and elapsed tags
are one. Only reconstructed Rust executes natively. No pending, unwind,
refresh write, normalization, full byte match, registration or gate
claimed. Next follow the mismatch branch into the compute poll and
establish how its returned vector is passed to the update wrapper.

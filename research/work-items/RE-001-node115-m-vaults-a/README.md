# RE-001 #3925 · Vault modification and the two map scans

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Main snapshot `45bdeafe4ff102700e1fd6186ba8396f6b380345`. MIT.
All target addresses are ELF virtual addresses, ends exclusive.

## Question and issue assessment

Can a single Rust caller recover the owned action, ordered updates and both
compact and tree scans in Vault::modify? The local #3925 vaults owner ledger
assigns 0x44ad030 to vaults. At this revision byte-coverage.json contains
263 vaults code rows, zero vaults extent mismatches and no row overlapping
[0x44ad030,0x44ad9d4). This remains valid reconstruction work. The issue
association comes from the assignment and local i3925 records. No hosting
metadata was queried to verify authorship or live status.

The earlier RE-001-node115-vaults-behavior-gates and src/vaults/src/modify.rs
supply behavior with precomputed checks. RE-001-i3925-vaults-deposit-iterator
compared a callee and RE-001-i3925-vaults-modify-unwind studied landing pads.
This packet independently implements the whole caller with projected layouts,
actual owned strings, a relationship destructor, lazy fallback and two typed
hybrid iterators. It compares its entire compiler symbol including cleanup.
Only the existing MIT L1Map implementation and binary-derived test data are
imported. No registry candidate or gate credit.

## Replay from the repository root

Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, rustc 1.95.0
(59807616e, LLVM 22.1.2), GNU objdump 2.42. Static ELF analysis only.
Only independent Rust tests execute. Temporary builds go under work/.

```sh
set -eu
p=research/work-items/RE-001-node115-m-vaults-a
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/replay.py" >work/m-vaults-a.log
cmp "$p/offline.log" work/m-vaults-a.log
```

Initial checks were `make doctor` (ran, Ghidra unavailable) and `make verify`
(artifact, signature and import checks passed, then the existing
tools/elf_index.py packet digest mismatch). Focused inspection used
`objdump -d -Mintel --no-show-raw-insn --start-address=0x44ad030 --stop-address=0x44ad9d4 artifacts/node/115/hl-node`.
Replay specifies all compiler commands including edition 2024, -O, checked
overflow, --crate-type=lib --emit=obj and --cfg baseline or candidate.
Tests use --test with the same optimization and overflow settings.

## Observations

The PC-relative signed 32-bit start and size in FDE 0x12a6420 agree with
work/index/node-115-fde.tsv. Call 0x2bef6cd resolves via RELATIVE relocation
0x64e7998. offline.log lists every target call, raw section hashes, candidate
relocation offsets/types/addends and selected instruction bytes at body offsets.
No placement or masking. Same-offset counts compare the common prefix length
position by position. LCS counts whole byte-identical instructions in order,
allowing gaps. Neither metric gives coverage credit.

| Body | Bytes | Instructions | Calls | Same-offset bytes | Exact instruction LCS |
|---|---:|---:|---:|---:|---:|
| Target |2468|540|21|2468|540|
| Ordinary Iter::next |2903|667|21|152|43|
| Out-of-line tree advance |2445|541|20|137|106|

The candidate restores separate tree advances corresponding to 0x44ad6b8
and 0x44ad876. Both caller scans copy 72 bytes after the separate constructor
calls. Compact paths advance by 32 and 40. Spot checks combine words at
row offsets 32 and 16 or value offsets 24 and 8. The candidate emits fewer
OR sites than the target. The stack reservation is 0x138 versus 0x128.
There are nine Rust deallocation relocations versus ten target calls to
0x635de30. Same-offset agreement fell even as the instruction LCS rose.

## Inference and limits

Field names follow the earlier behavior evidence. The 0x158 stores are
modeled as capacity and length with an uninitialized middle word, without
assigning the discarded pointer any meaning. The relationship word is
tested at full width for conversion and low 32 bits for the last policy.
Hook types, unused margin argument, summary extent, relationship storage
and result padding are projections. They are unsuitable for linking against
the node. Helper ABI, allocator, lazy data, call targets, unwind metadata,
vtables and whole ELF identity remain unresolved. Next compare string
cleanup sharing under the target allocator and the separate spot loop exits.

The 148 existing TSV rows run with real deque and tree cursors (wrapped
deques for multiple entries). Checks cover tags, reported numeric or length
payload, relation, string lengths, float bits and flags. Test hooks supply
margin exposure and maps. They do not reproduce allocator state, forced
unwind or the original lookup. Seven single-bit changes to object thresholds
and policy displacements fail the operand checks. An independently compiled
commission cutoff mutant fails rand_048. These tests establish partial
behavior and code generation only.

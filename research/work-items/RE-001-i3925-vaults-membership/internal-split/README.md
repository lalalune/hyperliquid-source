# RE-010 #3925 · Cascading vault membership splits

Vaults, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Base 7944ec8d680f7966a62233b41a1afc1c755f87e2.

## Evidence

Change types: non-ui

Proof of change: before.txt records the base returning None for a full
parent. In src/node115-vault-weight-update/membership.rs split_path now
propagates the old separator and new right child up through full parents.

Runtime logs: target.txt captures the internal loop inside the ELF VA FDE
0x3506430..0x3506dca. See ../leaf-write/target.txt for calls from both
occupied writers through 0x3709013. At 0x35066bd the child index selects
the gap. At count 11 the tests from 0x35066db pick old pivots 4,5,5,6 for
slots below 5, 5, 6 and above 6. The 328-byte sibling receives 10-pivot
keys at 0x35067b8 and 11-pivot edges at 0x3506820. The loop at 0x3506830
rewrites parent and index for all copied children. After the side choice
at 0x3506870, insertion shifts trailing keys and edges and relinks from
gap+1. The backedge at 0x35069fa resumes promotion at 0x3506680.
At a null parent 0x3506a54 increments height and 0x3506a73 checks depth.

Test results: results.txt records 26 Rust tests and 720 static cases each
in debug and release. All 9,987,408 output bytes per profile agreed,
including inactive storage, context through length, nodes and change flag.
288 height-one cases vary every leaf and gap. At height two, 288 cases
split through the root and 144 stop at a five-key root. Both writers use
synthetic in-order big-endian suffixes. Redirecting index stores at
0x3506848 and 0x35069ae changes 720 and 370 snapshots respectively.
regression.txt retains both profiles for the previous 916 cases.

## Reproduce

From repository root with make fde-index output and default linker.
The optional baseline requires the base object and should fail.

~~~bash
d=research/work-items/RE-001-i3925-vaults-membership
p=$d/internal-split
bash "$p/baseline.sh"
bash "$p/target.sh" | diff "$p/target.txt" -
bash "$d/leaf-write/check.sh" "$p"
bash "$d/leaf-write/check.sh" "$d/leaf-split"
bash "$d/leaf-write/check.sh"
~~~

Replay extends the MIT leaf-write fixture with two-byte key variation,
height two and additional scratch space. Same occupied lookup, allocator
and byte-operation hooks. No node execution. Preflight is adapter behavior
for valid trees with disjoint spare buffers. Deeper trees, allocation
failure, unwind, compiled equality and relocation closure remain untested.
No masks, registration or gate. Next compare occupied balance writes
alongside the membership snapshots, including signed overflow.

# RE-008 #3928: compact insertion preserves physical row ownership

Component: staking; sole target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `b521426d1c10c099f458b670f42e55736061fce0`. Static inspection only.
Executable code here is independently authored MIT Rust; no target execution,
instruction emulation, byte transplantation, normalization masks or gate changes.

## Question and overlap

The [ring-index packet](../RE-008-i3928-staking-ownership-ring-index/README.md)
left insertion at 0x4546140 unresolved. Does the logical insertion index preserve
physical ownership when overlapping rows move across the ring seam? This packet
resolves spare-capacity insertion and its copy helper, not lookup/replacement.

Fetched origin/main once to a3b36188d; inspected HEAD..origin/main paths and
`git grep -l '4572f70' origin/main`. No newer physical insertion implementation
was found. The older [logical state packet](../RE-010-link-staking-state-115/README.md)
records these helpers as context but expressly excludes physical map bytes.
The map-in-record packet binds the live pointer, not heap row movement.
Catalogue seed-candidates.json has no inferred seeds; actual FDEs are used.
No inventory/literal interpretation changed.

## Observations: original bytes, FDEs, CFG, ABI

Coordinates are ELF VAs, ends exclusive. observations.json records body hashes,
file offsets, FDE bounds, all 17 direct CFG edges, relocations and selected
caller argument preparation. disassembly.txt retains original bytes and complete
decodes of two small bodies (1,076 bytes), plus the selected caller window.
No all-callers census or whole-node coverage denominator is claimed.

- Inserter FDE 0x4546140..0x4546245 (261 bytes): map pointer rdi, logical
  insertion index rsi, incoming 41-byte row pointer rdx. Selected xref:
  0x3ce1317. Window 0x3ce12cf..0x3ce1317 builds the row and forwards the
  lookup index. The earlier >=64 miss conversion gate belongs to prior work.
- At 0x4546148..0x4546155, index>length (+24) branches to 0x454622c,
  then slot 0x64df6b8 -> 0x1680e80. This guard precedes allocation/writes.
- Full capacity (length==[map+0]) calls slot 0x64eabb0 -> 0x455f010 at
  0x4546169, then reloads capacity/length. Growth semantics remain unresolved;
  spare capacity is an explicit model precondition.
- 0x4546176..0x4546180 compares length-index with index. The jae selects
  prefix movement, including ties. 0x45461c9..0x45461d7 decrements head
  (+16) modulo capacity, then 0x45461e2 calls 0x4572f70 with
  (capacity,data,old_head,new_head,index) in (rdi,rsi,rdx,rcx,r8).
- Suffix movement calls that helper at 0x45461b1 with
  (capacity,data,wrap(head+index),wrap(head+index+1),length-index).
  Head stays unchanged. Wrap subtracts capacity once when the sum>=capacity.
- Both paths select data+41*wrap(new_head+index); 0x4546206 increments
  length. The loads/stores at 0x454620a..0x454621d use 16-byte chunks at
  offsets 0,16,25, whose union covers exactly row bytes 0..40.
- Copy-helper FDE 0x4572f70..0x457329f (815 bytes): same source/destination
  or zero count returns at 0x457305d. 0x4572f90..0x4572fa9 computes
  forward circular distance and the source/destination tails.
  All copies scale by 41 and resolve to slot 0x64df568 = GLOB_DAT memmove.
  Register-held targets are loaded at 0x45730a8, 0x4573101, 0x45731b2,
  0x4573205, 0x4573257 and 0x4573051. No allocator, destructor, comparison
  or map-header write occurs in this helper. Actual libc code is external.

## Inference: ordered copy contract

Let C=capacity, S=source, D=destination, N=row count; A=C-S, B=C-D,
delta=(D+C-S)%C. Each (d,s,n) is one overlap-safe memmove of n rows.
Register flow yields these ordered plans; order is significant.

| Path | Condition after nonempty/different guard | Native block | Ordered copies |
| --- | --- | --- | --- |
| 1 | N<=A, N<=B | 0x4573150 | (D,S,N) |
| 2 | N<=A, N>B, delta<N | 0x4573081 | (0,S+B,N-B), (D,S,B) |
| 3 | N<=A, N>B, delta>=N | 0x45731e7 | (D,S,B), (0,S+B,N-B) |
| 4 | N>A, N<=B, delta<N | 0x4573185 | (D+A,0,N-A), (D,S,A) |
| 5 | N>A, N>B, delta<N | 0x4572fc8 | (A-B,0,N-A), (0,C-(A-B),A-B), (D,S,B) |
| 6 | N>A, N<=B, delta>=N | 0x4573239 | (D,S,A), (D+A,0,N-A) |
| 7 | N>A, N>B, delta>=N | 0x45730e0 | (D,S,A), (D+A,0,B-A), (0,B-A,N-B) |

Assumptions: canonical valid ring, head<C, index<=length<C, independent incoming
row buffer, address arithmetic fitting usize, and ordinary memmove semantics.
The general copy model assumes S,D<C, N<=C and
N+min(delta,C-delta)<=C. This excludes cyclic overlapping moves requiring extra
storage; the target helper does not check that condition here. Insertion
satisfies it because movement is one slot and count<=length<C. Corrupt headers
and invalid pointers are unclaimed.

## Independent checks

probe.rs executes these plans using safe Rust copy_within on byte buffers.
Its separate reference uses immutable snapshots and logical row insertion;
expected contents never depend on the plan or partially mutated data. Complete
physical buffers are compared, including spare slots and all row bytes.
Patterns distinguish rows and byte offsets; new row bytes are absent initially.

- 220,592 copy cases: C=1..32 and all S,D,N in the stated domain. All eight
  paths including no-op are exercised, covering single/double wrapping,
  overlap, nonoverlap, equality boundaries and zero copies.
- 711,935 insertion cases: capacities 1,2,3,7,16,31,32,33,63,64,65,80;
  every head, spare-capacity length and valid index. Includes 361,539 prefix,
  350,396 suffix cases and 11,143 ties. Sizes above the compact caller's
  conversion threshold test the generic helper, not caller reachability.
- Invalid index and full-capacity model inputs reject without mutation.
  Full-capacity rejection is a model scope guard, not native behavior.
- Six wrong runtime variants fail: reversed split-copy order, 40-byte stride,
  strict wrap comparison, suffix on ties, stale placement head, truncated row.
  These run in the same independently compiled executable. validation.json
  keeps first diagnostics and full stderr hashes; raw stderr stays in work/.
- 17 single-byte CFG-operand corruptions are distinguished with image/body
  hash gates bypassed. These test pin sensitivity, not mutation semantics.
- Two Rust builds are byte-identical. Model build determinism is not native
  equivalence; no Rust/native body or ABI identity comparison was performed.

## Reproduce and results

From repository root in the assigned Linux checkout:

```sh
make -j2 doctor verify > work/worker35/followup-doctor-verify.log 2>&1
python3 -B research/work-items/RE-008-i3928-staking-ownership-ring-insert/replay.py
```

Requires Python 3, Capstone, NumPy and rustc 1.95.0. replay.py authenticates the
whole target through the existing Image parser, rederives FDEs/CFG/relocations
and disassembly, and compiles twice with --edition=2021 -C opt-level=2.
Only authored programs run. Temporary output stays under work/worker35.
The model uses std only, with no Cargo dependencies/lockfile. check.py --write
explicitly generates evidence; ordinary replay never rewrites it.
MANIFEST.sha256 covers packet files; evidence.json pins parser/tool dependencies.

Focused replay and make doctor verify passed. Full suite/catalogue belongs to
the coordinator. No inventory/literal work was performed, so make reproduce
was not run. During packaging, a local shell heredoc failed before remote
execution with "no space left on device"; using a single quoted ./run argument
resolved that controller obstacle. A staged whitespace check found trailing spaces
on two rendered ret instructions; trimming the display fixed it without changing
bytes or semantics. Positive model checks had no failures.

Remaining gaps: growth/reallocation 0x455f010, compact/tree conversion,
B-tree ownership, unlink, all callers, native ABI and full identity. Next:
recover growth allocation and wrapped-row relocation, including header commit
ordering. No gate or full-component completion is requested.

# RE-002 #3929 · revm-handler reimbursement in node #115

Linux x86-64 ELF SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `fe3cb2e3e6458ea72f1e93535bfaa52a2fd1c5cd`. Static offline analysis only.

## Observations

The vendor inventory and build provenance agree on three unversioned paths.
The first vendor substring is at file offset 0x4348ee. Following
R_X86_64_RELATIVE addends to the full paths yields 39 Location-shaped
records in .data.rel.ro, three copies of each of 13 line/column pairs.
The log lists them and the corresponding source fragments.

Five selected enclosing FDEs reference post_execution.rs 90:24.
The verifier checks their PC-relative start and range in .eh_frame against
the index, decodes each from its start, then follows the local control flow.
At 0x2965e0f, 0x29a4955, 0x4342308, 0x4349325 and 0x5467505 a LEA sets
RDI to one of three records. Two 64-bit additions update the same register.
Each carry branches to the same call within its FDE, bypassing the normal
continuation. All five calls use slot 0x64df520, relocated to 0x1681da0.
That 25-byte helper forwards RDI in RDX, loads the add-overflow message
at 0x46eadd and calls through another slot resolving to 0x1680e80.
Reversing the second carry test at 0x546751d in memory fails the edge
check independently of file hashing.

The earlier zforks-wave2 packet's four handler windows total 1,194
bytes. Comparing its archived objects to actual FDE bytes gives 113
unequal bytes, all within 120 bytes of recorded relocation fields.
Their final placements remain unproved here. No masks apply to the
new control-flow checks. The earlier shared hashbrown helper match at
0x5be7f90 is separate from these callers.

## Interpretation and limits

The w2_revm40 and w3_revm41 harness locks pin handler 20.0.3 and
41.0.0 respectively. Both MIT archives have **identical complete files**
for all three paths despite distinct VCS revisions (see log). Neither
coordinates nor this arithmetic distinguish them. The shared line in
reimburse_caller sums remaining gas, reservoir and the refund cast to u64.
Compiling just that line with stand-in accessors and checked arithmetic
reproduces two carry edges, the same line and column, and a relocation to
panic_const_add_overflow. Unchecked compilation removes both branches.
The compiled probe sets RDI on the cold path and uses different registers.
This supports checked reimbursement arithmetic locally. Operand origins,
Gas layout, caller identities, whole-crate equivalence, private edits,
exact Cargo lock, features and global compiler flags remain open.
No registerable exact window or gate change is claimed.

## Evidence

- Change types: non-ui
- Test results: Linux AMD64, Python 3.12.3, pyelftools 0.32, Capstone 5.0.7,
  rustc +1.95.0 (59807616e, LLVM 22.1.2). Run from repo root with the
  node-115 FDE index present. The no-argument check needs no archives.
- Proof of change: five local CFGs and the checked/unchecked source comparison above.
- Runtime logs: offline.log contains the full two-archive replay. No node execution.

```sh
P=research/work-items/RE-002-node115-dep-vendored-crates-revm-handler-proof
python3 "$P/verify.py"
(cd "$P" && sha256sum -c MANIFEST.sha256)
# Public inputs if absent. The verifier checks both lockfile hashes before parsing.
curl -fsSL https://static.crates.io/crates/revm-handler/revm-handler-20.0.3.crate -o work/handler20.crate
curl -fsSL https://static.crates.io/crates/revm-handler/revm-handler-41.0.0.crate -o work/handler.crate
python3 "$P/verify.py" work/handler20.crate work/handler.crate >work/handler.replay
diff -u "$P/offline.log" work/handler.replay
```

# RE-001 #3914 · Named approval at 0x3be7200

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Partial comparison for l1-shared. Base a11145b5be7. No registry or gate credit.

## Question and result

The [earlier Rust approval](../RE-010-node115-agent-named-approve-partial/)
shared two stack slots that the target kept separate. Its frame was 0x108,
its body 1,898 bytes and its strict normalized comparison 290/397.
Can a Rust implementation recover the entire stack layout?

[The new method](named.rs) gives the target frame of 0x128, the complete
1,942-byte length and **393/397** normalized instructions without masking
any stack offset. The caller saves the input address reference before the
reverse lookup. In the replacement branch the binding for the replaced
set is declared before replacing the row, then assigned at the pending-map
insert. The deadline is a local before constructing the pair. The result
is still dropped at the end of the branch. For this experiment LLVM uses
the lifetime start markers instead of the first use to start stack
intervals. This flag and the local names are probe choices.

[build.sh](build.sh) stages the locked probe under work/ and changes only
the named module. Cargo 1.95.0, release, opt-level 3, overflow checks,
ThinLTO and saved objects. The existing allocator and seconds conversion
are stand-ins. Only the reconstructed synthetic behavior probe runs.

Both clean builds have identical compiled sections, relocation records
and linked bodies. [compare.py](compare.py) compares the whole FDE
[0x3be7200, 0x3be7996) against [unlinked.bin](unlinked.bin). Raw agreement
is 1,780/1,942. The only excluded fields in the second count are 14 PLT32,
12 GOTPCREL and 14 PC32 compiler relocations, four bytes each.
[records.json](records.json) records all offsets, addends, names and
observed node destinations. Only terminal .llvm numeric suffixes are
removed. The node instruction forms and field positions must agree.
For the three MOVD loads Capstone 5.0.7 reports a two-byte displacement.
The verifier checks the decoded displacement against all four trailing
bytes and the compiler relocation at the same offset.

The resulting comparison is **1,772/1,782**. All ten differences are in
the four instructions at 0x3be77d3..0x3be77e2 (exclusive end). No
reordering or additional masking is applied.

| Build | First transfer from RAX | Second transfer from RAX |
| --- | --- | --- |
| Node | +0 through RCX to RSP+0x44 | +8 through EAX to RSP+0x4c |
| Rust | +8 through ECX to RSP+0x4c | +0 through RAX to RSP+0x44 |

Both store the twelve deadline bytes for disjoint source and destination.
RAX and RCX differ immediately afterwards. No register or aliasing
equivalence is assumed. The linked instruction comparison uses the earlier
indexing of branches, callee classes, read-only contents and symbolic
addresses. All 26 calls have a bijection over 18 destinations. This does
not prove helper bodies, data placement, GOT bindings or unwind identity.

The earlier probe's separate archived-link self-test still fails locally
on a changed non-call displacement. The saved negative result and original
checks are preserved. Here each fresh link is checked against its own
compiler section outside the exact relocation fields. A shifted field,
an extra differing byte and three timestamp-copy corruptions are rejected.

## Replay

From the repository root with pyelftools, Capstone and Rust 1.95.0.
[Offline log](offline.log) includes both synthetic runs and the original
failure. Omit --builds to replay only the stored object and node comparison.

```sh
D=research/work-items/RE-001-i3914-named-approval-3be7200
tmp=$(bash "$D/build.sh")
python3 -B "$D/compare.py" --builds "$tmp"
python3 tools/run_tests.py tests --only tests/test_l1_shared_named_approval_3be7200_115.py
(cd "$D" && sha256sum -c MANIFEST.sha256)
```

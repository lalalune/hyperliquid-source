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

## Differential replay through the pending set

[link.py](link.py) and [compiler records](link.json) follow the two direct
relocations in the same build. The field at +0x60a of approval names the
tree insertion at 0x3900d60. Its field at +0x166 names vacant entry
insertion at 0x370cdc0. In these helpers all 381 and 261 bytes outside
two and six compiler fields agree respectively. Both helpers already
have [separate evidence](../RE-001-pending-tree-3900d60/).

All three compiled unwind programs and exception tables agree. The
FDEs are 84, 80 and 56 bytes. The comparison places the CIE distance,
initial PC and, for approval only, the exception table pointer using
observed node locations. It compares the CIE contents with the personality
field cleared and the personality checked by symbol. Approval has ten
call-site ranges in a 69-byte LSDA at 0x2f6b34. These results establish
agreement of the records for the probe. They confer no unwind registration
while approval still differs in .text.

The [original harness](../RE-001-i3914-l1-shared-agent-named-approve-exec/)
interprets the node side. A second instance fetches these three Rust
bodies at separate interpreter addresses. The two calls between them
use the compiler symbol bindings. Other code, import and data destinations
use measured node displacements, including interior addends. Only the
four-byte compiler fields are filled. All other instructions, including the
four differing moves, remain as compiled. Both sides use the original
allocator, libc, Once and panic hooks. No native node execution or
independent placement claim is involved.

All 652 seeded and fixed inputs agree on the stored vector, full tracker,
live allocation addresses, sizes and contents, and the harness results
including frees. Of 143 replacements, 137 take the timestamp at RSP+0xa4
and six take the maximum at 0x4679d0. Neither overlaps RSP+0x44..+0x50.
The other 509 inputs never reach this copy.

At +0x5e2 the only general registers allowed to differ are RAX and RCX.
The load at 0x3be77f1 overwrites EAX. Only RCX can differ at 0x3be7809.
The pending tree is empty on this path. After the load at 0x3900e8c,
all sixteen general registers agree at 0x3900e90 and again at 0x3be780e.
This is a path-specific observation. It leaves the byte discrepancy open.
Shifting a timestamp or key read in each body separately changes case 5.
The tests also reject a different child binding, unwind opcode or LSDA byte.

Run the following after the builds above. Omit --builds to use the archived
compiler objects. See [link replay](link.log).

```sh
python3 -B "$D/link.py" --builds "$tmp"
```

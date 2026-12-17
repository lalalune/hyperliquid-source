# RE-001 #3929 — link the command constructor and spawn environment collector

Foundation rust-std dependencies, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working revision 68847f636f9d0f168bc6a896674aa24cc346011c. The sibling
comparator pins the pre-change registry at b9be388e57f2f865838ba58986b07052ed1eafab.
MIT analysis, compiler text Rust Project MIT OR Apache-2.0.

## Evidence

Change types: non-ui

Test results: run from root, cached dependencies, baseline Git history,
Linux x86-64 Python 3.12.3, GNU binutils 2.42 and rustc 1.95.0 (59807616e)

```sh
q=research/work-items/RE-001-node115-utils-two-word-fastpath/spawn-command-env
bash "$q/../spawn-signal-exec/build.sh"
python3 "$q/check.py" >work/cenv.log && cmp work/cenv.log "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: [offline.log](offline.log) retains original and linked
hex, compiler hashes, readelf -wf boundaries, slots, destinations,
differences and controls. Reuses the two isolated release ThinLTO
[probe builds](../spawn-signal-exec/) with its documented lock and
settings. Both agree with the original ThinLTO census sections. Static
only, no execution of probe or target.

Proof of change: follow the [command construction](../../RE-012-command-construction-115/)
caller at ELF VA 0x1536230 via 0x64e0ee0 to Command::new. The disjoint
[FileAttr witness](../cstring-adapters/) at 0x5c78ce9 selects the
slice CString constructor via 0x64df718. Reject the other constructor
slot. The second residual field calls CStringArray drop at 0x5c75080.

Separately spawn at 0x5c84ab0 calls vars_os via 0x64ec728. Its
[lock witness](../environment-lock/) before fork identifies 0x64ffff0
for eight references including the flag at +8. Match the remaining
tuple and vector cleanup calls to 0x5c75360 and 0x5c73a20 by full
census names. All three cleanup peers independently compare equal.

Use S+A-P for all 44 fields. Resolve imports from GLOB_DAT and PLT,
registered helper placements via unique RELATIVE slots. Recheck the
prior constant-references literal and two source locations by digest
and uniqueness (text file offset VA-4096, rodata VA, descriptors
VA-8192). Single +1 shifts, first opcode flip and truncation fail
for both bodies. No masks.

## Controller handoff

Replace the following existing rows with linked hex and SHA-256 on
the matching ID lines. No additional extent or full gate requested.

| ID | ELF VA half-open | Before | After | Closed fields |
|---|---|---:|---:|---:|
| node115-thinlto-5c94cb0 | 5c94cb0..5c95025 | 879/885 | 885/885 | 2 |
| node115-thinlto-5c9a710 | 5c9a710..5c9abac | 1148/1180 | 1180/1180 | 10 |

38 more equal bytes. Helper placement does not establish transitive
identity, runtime behavior or first-party ownership. Next isolate
the parent spawn ThinLTO inlining difference using the original sv1
harness before assigning its remaining operands.

# RE-001 #3929 — startup signal policy and the spawn child

Foundation, rust-std dependency. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline and registry pinned at b9be388e57f2f865838ba58986b07052ed1eafab.
MIT analysis, Rust Project compiler output MIT OR Apache-2.0.

## Evidence

Change types: non-ui

Test results: from repository root with baseline history, cached Cargo
dependencies, Python 3.12.3, binutils 2.42 and rustc 1.95.0 (59807616e)

```sh
q=research/work-items/RE-001-node115-utils-two-word-fastpath/spawn-signal-exec
bash "$q/build.sh"
python3 "$q/check.py" >work/exec.log && cmp work/exec.log "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: [offline.log](offline.log) records two matching ThinLTO
section and relocation extractions using the sibling cstring-adapters
manifest and lock (release thin LTO, overflow checks, jemallocator 0.6.0).
Static only. No probe or node execution. This uses the distributed sysroot.

Proof of change: both lang_start_internal stores at ELF VAs 0x5c99b4b
and 0x5c99bc0 have compiler PC32 ON_BROKEN_PIPE_USED fields with addend
-5 including the final immediate byte. Both independently yield 0x64ffffc.
The [spawn signal study](../../RE-012-spawn-signal-defaults-115/) covers
the attribute path. Here the load at 0x5c8653b corroborates the address
and E8 at 0x5c86b7f reaches do_exec. Its load at 0x5c87354 skips
signal(13, 0) on nonzero. These are conditional static edges.

Apply S+A-P to all 36 compiler records with ELF GLOB_DAT and PLT
bindings, four calls to io::Error drop at 0x5c74b90 and one ChildPipes
drop at 0x5c75030 (both linked peers rechecked), and the startup byte.
Recheck every FDE via readelf -wf and the target text at VA minus 4096.
Separate +1 destination shifts, opcode corruption and truncation all fail.

## Controller handoff

Replace node115-thinlto-5c870c0 at [0x5c870c0,0x5c874cd) using the ID
line's linked hex and SHA-256. Six open fields closed, 1014/1037 to
1037/1037 equal bytes, no masks or new extent. No full gate requested.
The minimal spawn parent is 10681 bytes versus 9849 in #115, excluded.
Startup is a field witness only. Dynamic callbacks and import behavior
remain outside scope. Next check vars_os used by the parent.

# RE-002 #3929 · Threadpool worker unwind dispatch on #115

Linux x86-64 node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested parent `f7af0efa5b74dcab057d07570eaa72276c5af13e`.

## Question and result

Which worker calls dispose of the receiver before replacing the worker?
The sysinfo-threadpool-link packet already links the 600 bytes of
node115-w2-thinlto-5cd6460 exactly. Its text alone does not select a
landing pad. Candidate for coordinator data review is the complete
60-byte compiler exception table at [0x401f88,0x401fc4), including tail
padding. Zero new text bytes. No registry or gate changes.

The FDE index row 122320 is confirmed directly from .eh_frame at
0x13d1054. The zPLR CIE uses signed PC-relative 32-bit start and LSDA
fields. They resolve to 0x5cd6460 and 0x401f88. The object associates
both sections through two R_X86_64_PC32 references in one FDE.
The 80-byte FDE differs at 11 bytes within the CIE back pointer and
two references. All 59 CFI instruction bytes agree. All 60 LSDA bytes
agree without masks. The log reports eight decoded ULEB call-site rows
as start, length, pad, action and contained call addresses.

* List, array and zero-channel receive calls go to 0x5cd6666, call
  MutexGuard drop at 0x5cd6960, then join sentinel cleanup at 0x5cd6689.
* The indirect job call at 0x5cd657d uses [r12+0x18]. Its pad 0x5cd6677
  skips guard drop and jumps to that join. The notification call shares
  this row. The normal path increments active and decrements queued before
  dispatch, then decrements active and calls 0x5cd6040 on return.
* The receiver expect failure at 0x5cd665e uses pad 0x5cd667c and
  PoisonError drop 0x5cd69c0 before joining. The 41-byte diagnostic
  and RELATIVE writer at 0x64c50a0 give the vendored location 756:26.
* The join calls Sentinel drop 0x5cd6a20. Its active decrement,
  conditional panic counter increment, notification, Arc increment and
  tail transfer to spawn_in_pool 0x5cd5ea0 explain replacement on unwind.
  The cleanup calls themselves have distinct action-1 entries. These
  are static routing observations. No scheduling, panic occurrence,
  successful respawn or personality implementation is demonstrated.

## Source and limits

RE-002-node115-vendor-inventory and RE-002-build-provenance agree on
src/lib.rs and no version in the path (suffix at file offset 0x44f2d4).
Use the licensed 1.8.1 file from RE-012-blst-threadpool-115's archive,
with attribution and licenses retained there and in
RE-002-node115-sysinfo-threadpool-link. That comparison also found
shared functions with 1.8.0. The evidence cannot select a unique
revision, rule out local edits or recover the original manifest.
The probe uses the latter packet's num_cpus 1.17.0 and libc 0.2.191 pins
directly with rustc. It only forces code generation. Neither executable runs.

An exploratory single-codegen-unit optimized object gave 0x1661 bytes
and a 16-unit non-LTO build gave 0x233. The final ThinLTO probe
reproduces the shape and unwind data. object.json preserves the worker
hex and actual RELA tuples (offset, x86-64 type, symbol, addend).
63 raw text bytes differ across the 84 bytes reserved by 21 relocations.
No differences outside those fields. No operands are rewritten.
offline.log gives offset, type, linked destination or slot and selected
registry ID. Direct peer symbol stems agree ignoring Rust hashes.
GOT contents, vtable identity, external implementations, CIE personality
and whole-image placement remain outside this comparison.

## Offline replay

From the repository root with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.32 and rustc +1.95.0 (59807616e), run

```sh
P=research/work-items/RE-002-node115-dep-vendored-crates-threadpool-proof
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 "$P/verify.py" >work/thread-check.log
cmp "$P/offline.log" work/thread-check.log
bash "$P/build.sh" >work/thread-object.json
cmp "$P/object.json" work/thread-object.json
```

The first comparison uses only packet evidence, registry and ELF.
It also redirects the job row's encoded pad to the valid receive pad
in memory and requires a wrong-cleanup rejection independent of hashes.
The second rebuild uses probe.rs and checksum-verified .crate files in
work/ or the Cargo cache. For a missing input the public archive URL
is https://static.crates.io/crates/NAME/NAME-VERSION.crate with the
pins above. Only num_cpus needed fetching here. Two legacy source
warnings are expected. MANIFEST.sha256 lists all other packet files.

make doctor passed. make verify failed independently in verify_packets.py
on the digest for ../../../tools/node115_lu_bintableinit_caller_6sites.py.
No full suite or hosted CI result claimed.

# RE-002 #11390 / #3929 · boxed job dispatch in std thread startup

Can an independent Rust build reproduce the dispatch and both cleanup paths at
0x155fa60? Linux x86-64 node #115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Initial review bf0aa906413e5f939677e90712503e713629347f, replay and overlap
recheck e19bacc9b70d89f3363025e9c1c03c364461c88c. MIT probe and replay.
Installed Rust library code is MIT OR Apache-2.0.

## Issue and scope

The supplied lalalune #11390 remains valid in substance. The catalogue has
no overlapping window here and rust-std still has non-relocation differences
(e.g. node115-i3929-hse2-22f3160). Seed candidates are empty. The two
compiler-builtins leads were already attributed to glibc by
RE-001-i11390-r6w01-libc-wrapper-attribution. Both getenv examples now
have thread sibling windows. RE-008-node115-panic-exit-paths already found
this indirect call and its caller. New here are the compiled whole body,
relocation resolution, exception table match and corruption checks. Candidate
classification is rust-alloc for Box dispatch within std thread integration.

## Replay from repository root

Requires the existing work/index/node-115-fde.tsv. Python 3.12.3,
pyelftools 0.32, GNU objdump 2.42 for initial inspection, rustc +1.95.0
59807616e (LLVM 22.1.2), x86_64-unknown-linux-gnu.

```sh
p=research/work-items/RE-002-node115-i11390-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/replay.py" > work/i11390-b.log && diff -u "$p/offline.log" work/i11390-b.log
```

Replay runs `rustc +1.95.0 -O -Clto=thin -Csave-temps -Clinker=true "$p/probe.rs" --out-dir "$tmp"`
in a fresh temporary output directory under work. The dummy linker leaves
post-LTO objects for inspection. No executable is required or run.
Initial capture used `python3 "$p/replay.py" --record > "$p/offline.log"`.
dispatch.bin contains the unlinked source object section only.

## Observations and inference

The call at 0x15b8e7b in FDE 0x15b8e40 passes the two words loaded at
+40/+48 through GOT 0x64e1198. FDE 0x105108c gives [0x155fa60,0x155fad3)
and LSDA 0x17a138. The 12-byte LSDA matches the candidate, including the
three-byte vtable call at +11 with cleanup at +62. Slot +24 dispatches,
size zero skips release, and alignment above 16 or above size selects log2
alignment flags. Both releases use GOT 0x64df4a0, bound to 0x635de30 by
R_X86_64_RELATIVE. The allocator identity follows the catalogue's hashed
_rjem_sdallocx window. PLT 0x63f0a50 uses the named _Unwind_Resume jump slot.

The ordinary ThinLTO probe without the compiler fence emitted a 120-byte
tail-jump variant. The acquire compiler fence after job invocation inhibits
that optimization without emitting a machine fence. This is a codegen
choice, no original source fence or synchronization semantics inferred.
Box<dyn FnOnce() + Send> is a compatible model. Exact bounds, closure
identity, allocation path, upstream source, full unwind metadata and whole
ELF equivalence remain open. No registry or gate edits.

## Evidence

Change types: non-ui

Test results: make doctor passed. make verify passed imports then stopped
at the preexisting tools/elf_index.py packet digest mismatch. Targeted
replay passed. Full suite and catalogue integration deferred to coordinator.

Proof of change: candidate.json proposes one 115-byte window. 103 raw bytes
match. Only object relocation fields at +52/+103 (GOTPCREL) and +111
(PLT32) differ. Applying destination plus addend minus field VA matches
115/115 with no other masks. The LSDA adds no text credit.

Runtime logs: offline.log and record.json. Single-bit mutations of the
vtable slot, each displacement and the LSDA landing pad all fail comparison.

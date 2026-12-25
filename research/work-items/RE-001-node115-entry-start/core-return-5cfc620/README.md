# RE-001 #3929 · Dispatcher return into current-thread scheduler storage

Component node-runtime, cross-module linkage. Linux x86-64 #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base f00aaa6bfb03b4c52d03ea4b3193ee0ce6fe956c. Static only.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, GNU readelf 2.42 and rustc 1.95.0 (LLVM 22.1.2).

```sh
p=research/work-items/RE-001-node115-entry-start/core-return-5cfc620
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/replay.py" > /tmp/return115.txt && diff -u "$p/offline.txt" /tmp/return115.txt
```

The script reads the ELF, uses readelf -wf and -rW and builds temporary
objects only. No Cargo dependencies or target execution. offline.txt retains
raw bytes, FDE rows, dynamic and object relocations, selected call-site
table rows and the complete comparison. All addresses are ELF VAs.

## Observations

The sibling dispatcher-unwind packet stopped at slot 0x64e17a0. This also
occurs on the normal path in the dispatcher called at 0x2cd83a2.
After 0x24535c0 returns, the dispatcher saves rax in r15. With an idle
word at rsp+0x230, it marks that word busy, conditionally calls 0x2ac6f60
on the previous rsp+0x238 value and stores r15 there. At 0x2ae2364
it passes rsp+0x220 through the slot relocated to 0x5cfc620. Both
normal continuation and its LSDA cleanup at 0x2ae24f0 pass the same
address to 0x2ab8830, whose selected fragment tests offset 24 again.

The complete FDE [0x5cfc620,0x5cfc6e6) rejects a leading dword of 1
and a nonzero word at +16. It takes and clears +24. Null skips the
exchange and notification. Otherwise it atomically swaps into +32 of
the object reached via +64. A displaced nonnull pointer goes through
0x5cf8810 and slot 0x64df4a0 with size 152. The call to 0x5ce6590
receives the reloaded shared pointer and zero. An unwind from discard
still releases the allocation. Both cleanup paths increment +16 before
resuming. The current-thread path suffix and coordinates 916:36 and
918:42 support the inferred scheduler role.

## Comparison and limits

Independent restore.rs, two identical rustc --edition=2021 --crate-type=lib
-O -C relocation-model=pie --emit=obj builds. Controller candidate for
dependency attribution pending review. Raw 162/198, placed 198/198 with
11 explicit PC-relative fixups, zero masks. The 20-byte exception section
including trailing padding matches directly. The wrong-offset Rust build,
a call bit flip and a landing-pad bit flip fail comparison.

The 33-byte diagnostic matches. Interpreting 67 as a tagged length is
inferred. The two source locations deliberately use a shorter path
(49 versus 87 bytes), with matching line and column but unresolved
file-pointer placement. Original types, atomic ordering beyond x86 xchg,
helper implementations, runtime reachability, complete unwind metadata,
and whole ELF remain open. No gate requested. Next compare the displaced
object destructor at 0x5cf8810 including its nested cleanup.

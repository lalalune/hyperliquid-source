# RE-001 #3929 — connect Backtrace::capture to the callback table

Foundation, rust-std dependency. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 3a42cea1f44a742326384f7a0026a3bbf6c12a1f.
MIT analysis. Rust sysroot MIT OR Apache-2.0.

## Evidence

Change types: non-ui

Test results: repository root with rustc 1.95.0, Python 3.12,
binutils 2.42 and the cached locked [parent harness](../spawn-parent/).
Two distinct Cargo target directories reproduce each text section
and its RELA list. All addresses below are ELF VAs.

~~~sh
q=research/work-items/RE-001-node115-utils-two-word-fastpath/backtrace-dispatch
bash "$q/../spawn-signal-exec/build.sh"
bash "$q/../spawn-parent/build.sh"
python3 "$q/check.py" >work/trace.log && cmp work/trace.log "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

Runtime logs: [offline.log](offline.log) records FDEs, original and
placed bytes, symbol bindings and corruption checks. Static only.

Proof of change and controller handoff, with no masks

| Function | ELF start | Raw compiler | Registry | Linked |
|---|---|---:|---:|---:|
| create | 0x5c8ae00 | 386 | 401 | 431/431 |
| capture | 0x5c8afb0 | 369 | 388 | 412/412 |
| call_once vtable shim | 0x5c82440 | 9 | absent | 13/13 |

Replace the first two windows and add the third. Retain 11 fields
from the pinned prior compiler candidates. Resolve the other 17 by
S+A-P and one new PLT32 call. Text offsets equal VA minus 4096.
The [startup layout](../spawn-parent/) predicts ENABLED at 0x6500059
and LOCK at 0x6500080. The store at 0x5c8afa6 uses addend -1 because
its immediate follows the displacement and the flag is at LOCK+4.
The cache path reaches the environment reader and calls create at
0x5c8b0ae. The panic slow path uses the hash-pinned tracing linkage.

The compiler places section 263 after the [waitid location](../pidfd-dispatch/).
Its predicted VA 0x64c3650 (file offset VA minus 8192) matches the
create LEA and header with null drop, size 24 and alignment 8. Two
absolute compiler relocations correspond to RELATIVE entries at +24
and +32. The first identifies the shim independently of its text.
The second points to the already exact closure at 0x5c80f90. The shim
calls that closure and returns AL=1. Reject swapped pointers, shifted
shim call, 28 individual operand flips, truncation and opcode changes.

No data-byte credit, complete unwinder or allocator closure, runtime
claim, first-party credit or gate change. Next check the unresolved
environment lookup at 0x5c9a340 behind the capture GOT call.

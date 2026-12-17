# RE-001 #3929 — blocking and polling child waits on Linux x86-64

Foundation, rust-std dependency. Node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision fdae4d7086f554b109cbdcac4062e11330638516.
MIT analysis. Rust sysroot remains MIT OR Apache-2.0.

## Evidence

Change types: non-ui

Test results: from repository root with cached locked dependencies,
rustc 1.95.0, Python 3.12 and binutils 2.42. Reuse the two independent
[sv1 builds and pinned registry](../spawn-parent/) and check their
complete waitid sections and text relocation lists for equality.

~~~sh
q=research/work-items/RE-001-node115-utils-two-word-fastpath/pidfd-dispatch
bash "$q/../spawn-signal-exec/build.sh"
bash "$q/../spawn-parent/build.sh"
python3 "$q/check.py" >work/pidfd.log && cmp work/pidfd.log "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

Runtime logs: [offline.log](offline.log) includes FDEs, both call
instructions, compiler bytes, relocations and linked hex. Static only.

Proof of change: replace node115-std-5c875f0 at ELF VA
[0x5c875f0,0x5c877a4). The published candidate matched 405/436 bytes.
The sv1 section with nine S+A-P fields placed matches 436/436 with
zero masks. The exact Process::wait and Child::try_wait caller bodies
pass EDX 4 and 5 at 0x5c94ab7 and 0x5c9031b respectively.
Three libc GLOB_DAT slots, the error destructor FDE and panic_fmt
RELATIVE slot account for six calls. Two PC32 operands select a unique
message and a file descriptor by path, length, line and column.

The last PC32 selects a table. Independently solve all six compiler
PC32 equations over aligned rodata. Only VA 0x947e7c satisfies all
24 bytes. Entries four and five share 0x5c87690. Table bytes are
outside the proposed text window. Text file offset is VA minus 4096,
rodata VA unchanged, descriptor VA minus 8192. Each shifted text
operand, table entry bit flip, opcode mutation and shortened body
fails exact equality.

No claim about runtime syscall results, complete helper internals,
first-party identity or acceptance gates. Next test whether the same
startup-derived BSS layout predicts both backtrace cache and lock.

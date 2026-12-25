# RE-001 #3929 · When does packet cleanup wake a scoped waiter?

Foundation / node-runtime, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on 1a3048ca50b0642b0019abc9224c719faa258de4.

## Reproduce from the root

```sh
d=research/work-items/RE-001-node115-entry-start/scope-notify-5cfc3e0
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 "$d/replay.py" >work/notify.log && cmp work/notify.log "$d/offline.txt"
```

Requires sibling scope-release-5ce8660 comparison helpers, Linux x86-64
UAPI headers, Python 3.12.3 with assertions, Capstone 5.0.7, pyelftools
0.33, GNU readelf 2.42 and rustc 1.95.0. Two std-only cdylib objects
with --edition=2021 -O --emit=obj -Cllvm-args=-inline-cold-callsite-threshold=90.
Only the --test build executes, with synthetic data and a recording syscall
substitute. Base make verify passed. Base make catalogue-check flagged
stale research/catalogue/components.json.

## Evidence

The prior scope-release packet followed final ownership. The same slot
at packet+16 is passed first to 0x5cfc3e0 by the call at 0x5ce83a2.
The caller subsequently decrements scope+0 and can enter 0x5ce8660.
This establishes ordering between notification and thread handle release.

At ELF VA 0x5cfc446 the result tag is cleared. A null scope bypasses
notification. Nonzero data and bit zero of the saved tag set scope+32
to one, otherwise the old flag survives. Disposal checks the entire tag
for nonzero. Synthetic even tags distinguish these predicates without
assuming those tags occur in valid packets. The atomic decrement at
scope+24 reaches zero only for an old count of one. Only then does the
helper exchange the 32-bit word at *(scope+16)+40 for one. Only old
0xffffffff selects the tail jump at 0x5cfc4a5 through GLOB_DAT 0x64e06b8
to syscall@GLIBC_2.2.5. Linux headers identify (202, word, 129, 1)
as a private futex wake of one waiter.

## Comparison and limits

notify.rs reuses the independent MIT Storage and Outcome definitions
from thread-result-5ce8390/result.rs. The target FDE and catalogue hash
cover [0x5cfc3e0,0x5cfc54e). All normal exits and initial exception cleanup
through [0x5cfc3e0,0x5cfc4f1) match 261/273 raw and 273/273 after four
GOTPCREL placements with addend -4, zero masks. The first LSDA row matches
5/5 bytes, covering the indirect destructor and landing at +0xcb.
480 synthetic cases include missing scope, retained failure, nonfinal count,
upper-word preservation and throwing destructor. The fatal test stub
raises after catch to expose state without aborting. 278 single-bit controls
cover the prefix and row. offline.txt includes both full bodies and LSDA data.

Full comparison fails. Rust emits 325 bytes against 366. The next instruction
is LEA versus the target MOV at 0x5cfc4f1. The remaining 93 target bytes
include global and TLS panic accounting, diagnostic handling and abort.
The Rust report boundary is unresolved. Exception tables differ beyond the
first row and in their headers. Rust atomic orderings are inferred. No
dynamic execution, complete source identity, new registration or gate claimed.
Next resolve the cleanup return pair from 0x5bb19f0 and the cold diagnostic
handoff at 0x5cee210.

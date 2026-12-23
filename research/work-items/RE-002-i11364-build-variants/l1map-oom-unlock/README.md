# RE-002 #11364 · Which OOM hook calls unwind through the backtrace lock?

Foundation, Linux x86-64 #115, ELF virtual addresses.
Target a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 95f7a52487d27eb570c9c2cab44d3d18fac71c73. Offline static comparison.

## Reproduce

Use both [locked builds](../l1map-hook-env/README.md#reproduce) and
the object selection in [grow.py](../l1map-grow-errors/grow.py).
From root with Python 3.12.3, Capstone 5.0.7 and rustc 1.95.0 (59807616e)

~~~sh
b=research/work-items/RE-002-i11364-build-variants/l1map-oom-unlock
python3 -B "$b/oom.py" >work/i11364/oom.final
cmp work/i11364/oom.final "$b/oom.log"
(cd "$b" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

- Change types: non-ui
- Proof of change: Extends the allocation failure edge at 0x141e251 through the default hook and links its LSDA to the actual lock, formatter, write and error-drop destinations. Resolves four jump-table fields from object relocations and checks five format references.
- Runtime logs: [Offline comparison](oom.log) records object hashes, both bodies, CIE/FDE bytes, LSDA bytes, filters, header rows, relocations and target disassembly.
- Test results: 18 complete bodies and unwind pairs, 1681 fixed bytes of 2021, 85 four-byte fields, four LSDAs. Reject truncated code, each fixed and LSDA byte with its low bit inverted, shifted table and shifted literals. Unwind addresses compare by referent. No captured binary executed.

## Findings

Two argument swaps preserve alignment then size on entry to rust_oom
at 0x5c9af00. The short backtrace helper reaches 0x5c81140. A null
hook at 0x64fffb8 selects 0x5c9ad9a. A returning hook leads to abort.
The default hook exchanges one into 0x650005a. A prior nonzero byte
selects the shorter path through the longer warning and skips locking.

The first failure writes before acquiring 0x6500080. The lock helper
reads +4 twice in separate paths (PC32 addend zero). Its global
panic counter and slow check agree with the drop helper. For the
four style indices, PC32 addends less each table field offset yield
+170, +222, +274 and +307. The 16 bytes at 0x948708 match after
placing the object table relative to the target hook. The last index
goes straight to normal release.

Only [145,307) selects +331. It includes the style call and three
write/drop pairs, including the last call whose return IP is +307.
Both releases pass the saved flag and same lock to 0x5c74d60. Its
exchange clears the word and old value two selects the wake tail.
The exceptional path restores the exception from R14 for 0x63f0a50.

The write helper at 0x5cad560 selects +116 on two calls. Its cleanup
drop at +129 selects +142 with action one and filter -1, reaching
panic_in_cleanup. Inside that drop at 0x5c74b90, the indirect call
selects +135, with conditional payload and unconditional 24-byte
wrapper deallocation before resume. Four calls in the display helper
at 0x5ca58d0 select +415 and share the same resume destination.

## Limits

These are static routes. Custom hooks, dynamic destructor targets,
import behavior and runtime reachability remain unresolved. Existing
bulk results overlap the bodies. No new window or whole-section gate
proposed. Next bind the indirect formatting dispatch from the stderr
writer to its object vtable and verify the selected cleanup edges.

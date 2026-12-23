# RE-005 #3912 · trailingStop syntax allocation fallback

Action-wire on Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference and working base 4eadddabcac9ed063ce2cde9ec6cf5782da4521f.
The syntax-failures replay ended at the fallback pointer. Does the
linked writer reproduce its first and subsequent diagnostics and cleanup?

## Reproduce

From root with the parent offline cache and profile, rustc 1.95.0
59807616e, Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7.
Reuse the two ordinary builds of syntax-failures or create them as below.
Only static reads of ELF files. Corruption tests use private memory copies.

```sh
p=research/work-items/RE-005-i3912-pretty-trailing-stop
bash "$p/build.sh" work/i3912fresh
bash "$p/build.sh" work/i3912repeat
q=$p/syntax-hook
PYTHONPATH=work/esc-libs python3 -B "$q/replay.py" work/i3912fresh work/i3912repeat | diff -u "$q/offline.log" -
```

## Evidence

ELF VAs. From syntax-failures, writer 0x46d4847 calls the syntax constructor
whose 40-byte failure reaches 0x5c81140. Its +15 fallback load supplies
0x5c9ad9a for the call at +36 when the custom hook is absent. This replay
checks that edge and the entire FDE [0x5c9ad9a,0x5c9aeff).
At +13 xchg installs 1 at 0x650005a in BSS. Nonzero old value selects
the 96-byte template at 0x4443c8 with the recursion warning and jumps
to the epilogue. Zero selects the 39-byte template at 0x430e1e.
Both format the second word via 0x1689420, call 0x5cad560 and drop
the result via 0x5c731f0. Names follow linked Rust symbol bindings.

Only the first path takes the backtrace lock and calls 0x5c9af30.
The four signed offsets at 0x948708 resolve relative to that table
to hook +170, +222, +274 and +307. The first two use formatter
0x5ca58d0 with byte 0 or 1. The third uses the 78-byte hint at
0x949141 (encoded length 157). The last goes directly to lock cleanup.
The LSDA maps [145,307) to landing pad +331. Both releases use
0x6500080 and 0x5c74d60. The pad continues to _Unwind_Resume
through the checked PLT import.

## Implementation and comparison

offline.log records both complete std object extractions, linked bytes,
data, target and controls. One function, 267/357 raw bytes against build
one and 357/357 after placing all 28 PC32, GOTPCREL or PLT32 fields
(addend -4). Four more PC32 records reproduce the entire table.
Object inputs agree. Linked literal fields differ at +51, +195 and +247
between builds, with equal data. Compare CIE/FDE except personality
displacement, CIE distance, PC and LSDA pointer. All 21 LSDA bytes agree.
45 single-bit controls cover code, every field, each table entry,
diagnostics and the landing pad reference.

## Results and limitations

Attach the fallback edge to existing foundation node115-thinlto-5c9ad9a.
No new registration or gate. No execution, runtime state, personality,
callee body or whole-ELF claim. The writer extent mismatch remains.
Next check how 0x5c9af30 selects the four table entries.

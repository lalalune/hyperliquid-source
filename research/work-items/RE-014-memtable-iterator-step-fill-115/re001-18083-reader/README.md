# RE-001 #18083 — Can a successful reader change the StepFill buffer?

Storage, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d9c9f7393eaf098492a25d82d882d1d28821fe6a. Static observation and
conditional inference for the two iterator tables in ../re001-18083-skiplist-buffer.

## Reproduce

From the repository root on Linux x86-64 using Python 3.12.3, Capstone
5.0.7 (Intel, detail enabled) and GNU readelf 2.42 (-WS, -Wr, -wf)
run the following offline. The sibling resolve.load checks digest, sections,
relocations and gapless decoding of all five FDEs. The log retains the
selected paths in VA order with raw bytes, without normalization.

```sh
d=research/work-items/RE-014-memtable-iterator-step-fill-115/re001-18083-reader
python3 -B "$d/trace.py" | diff -u "$d/trace.log" -
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Previously receiver stability was assumed between 0x5f08961 and 0x5f08851.
Take valid inner, known predicate, default provider, clear status, no prior
detail, and short lengths 8 and 0. Assume normal SysV returns, guard success,
separate stack and objects, addressable input without pointer wrap and no
concurrent mutation. Branch choices are supplied to the static walk.
No captured execution or computation of check values.

At 0x5f08964..0x5f0896f the call supplies stack output, getter return,
width and zero. Reader RBX is this stack output. The first length takes
0x5f07850 then 0x5f076de, subtracting eight for the first span. The second
takes 0x5f078b0. Thus the four calls into 0x61c3530 get lengths 0, 0, 1,
8 respectively. All three distinct leaf paths have zero stores and no calls.
Reader explicit writes are local stack slots and output offsets 0, 4, 8.
Push and call implicitly save registers and return addresses on the stack.

For equal comparisons at 0x5f079cd, 0x5f077ff, 0x5f079e5 and 0x5f078cf
(widths 1, 2, 4, 8), 0x5f07808 clears status. Outer stores touch stack
and offsets 0x68..0x6d and 0x70..0x77 only. The previous detail test skips
deallocation. The zero low byte rejoins 0x5f08819. Both loads use outer+0x50.
Neither current field (+0x10 or +0x38) changes, so the second getter
returns the same current+8. Only this second use represents default_buffer
in the model, since reader abstracts the first.

## Implementation and comparison

Four of four selected equal routes pass. Three in-memory mutations are
rejected (store into the receiver slot, nonzero result code, changed reload).
The raw trace is the comparison record. No Rust implementation, byte match,
registry entry or gate requested. No inference for longer inputs, different
providers, old detail destruction or abnormal returns. Next trace whether
a short first length can reach the second getter after error construction.

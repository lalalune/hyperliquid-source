# RE-001 · Sorted-unique clear · one load of the virtual head

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static disassembly and Python model tests only. Based on
489bb47ca47956b736ba372d684eef08e1d43f3f after #11472.

The 568-byte FDE spans 0x5d50470..0x5d506a8. On the flag-set path the
pair disposal call at 0x5d50583 precedes the end check and possible
reset at 0x5d50593..0x5d50599. The routine loads the head qword from
[rbp] once at 0x5d5059d. The test and conditional jump use that RAX.
A zero qword jumps straight to the stores at 0x5d505e4.
On the other path the two loads into RSI and RDI leave RAX intact.
The call at 0x5d505ae uses RAX, then 0x5d505b0 reads the chain.
The flag-zero path bypasses these accesses. See the parent main.txt.

The test changes the backing head slot while reading the argument pair
to detect a second lookup. This is an instrumented model control, without
any assertion about concurrent writes in the node. It checks the disposal
and end reset before the single load, the head call before the chain,
a pointer with only bit 32 set, a wrapped null and the flag-zero bypass.
The model still groups both arguments into one tuple and logs calls.
No callback execution, input-shape change or new coverage is claimed.

Run from the root with the pinned node available as work/hl-node-115.bin.

~~~sh
PYTHONPATH=. python3 -B tests/test_sorted_unique_clear_50470_115.py -v
python3 -B research/work-items/RE-001-sorted-unique-clear-50470-115/verify.py
~~~

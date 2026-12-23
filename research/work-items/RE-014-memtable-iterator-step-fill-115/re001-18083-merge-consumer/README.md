# RE-001 #18083 — Does a merge caller preserve StepFill's null result?

Storage and snapshots, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 0c24d1957c9bf3b49a0daba8509722b1797c1204. Conditional static
observation. The preceding reader packet stops at the StepFill return.
This packet follows one potential consumer through its own return.

## Reproduce

From root with Python 3.12.3, Capstone 5.0.7 Intel detail and GNU binutils
2.42 (readelf -WS -Wr -wf, objdump -d for the inherited reader check).
No captured execution. The sibling inline.py replay requires a reviewed
model digest as documented there. The sibling resolve.load verifies the
ELF digest and decodes all four additional FDEs without gaps. consume.log
records their bounds, relative relocations and selected instructions in
path order, unmasked, using original ELF VAs.

```sh
p=research/work-items/RE-014-memtable-iterator-step-fill-115/re001-18083-merge-consumer
python3 -B "$p/consume.py" | diff -u "$p/consume.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Use the address points 0x64d6340 from RE-002-node115-rocksdb-merge-iter-vtable
and 0x64cc648 from the parent StepFill analysis. Assume a merge object M
with M+0x2a, +0xa8 and +0xb8 clear, a single wrapper W at both M+0xb0
and the first slot of the array addressed by M+0x118, W+0x50 dword zero,
and W pointing to this memtable iterator. Assume M+0xd0 holds one,
M+0x120 equals M+0x128, separate writable storage, ordinary ABI returns,
passing stack guards and no concurrent changes. The walk supplies branch
choices for these assumptions. It does not establish construction of M.

Four table slots match their comparison relocations. The first admits
the inline advance at 0x617d85e. The child +0x40 call at 0x617d871 passes
W+8 to 0x5f08790. Under the width-zero inline.py premises, the getter
at 0x5f08851 precedes decoding, even for the overlong prefix. AL=1 is
stored separately at W+0x20. Its reload takes 0x617da28, skipping the
child +0x68 status call at 0x617d895.

At 0x61753d0 the index is zero and the computed count is one. The unsigned
1 < 1 branch falls through at 0x617582b. The helper writes -1 to M+0x138
and stores the same W back to slot zero. At 0x617d140 the nonempty test,
wrapper kind and zero M+0xa8 lead to child +0xb8. Its entire seven-byte
FDE at 0x5df7640 returns zero. The helper exits and 0x617d967 reinstalls
W. The remaining guards check wrapper presence, merge status and method
identity. No slice pointer check occurs. The two qwords and two individual
bytes copy to the outer result and EAX becomes one.

## Implementation and comparison

Three of three static field transfers preserve the result. The synthetic
buffer base 0x10000 distinguishes offset five from null. The final six
0xcc bytes mark untouched padding in the comparison fixture. Prefixes in
the log specify decoder input only. Assume readable backing for the payload.
Six instruction mutations fail, covering output address, success edge,
singleton comparison, probe slot and two result offsets.

The Python model's exception for the first case therefore differs even
across this caller boundary. PR #18084 addresses callback order only.
No claim of real malformed input, general caller acceptance, Rust equivalence,
new byte registration or full gate. Next compare the child false edge
after a reader rejection with the successful null result.

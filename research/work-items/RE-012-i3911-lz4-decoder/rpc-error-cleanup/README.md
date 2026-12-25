# RE-012 #3911 RPC LZ4 error cleanup

Transport, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference revision 3532f5f34293ffe01a6cdf30df60e054c5bc8ac7.

## Reproduce

Use the [dispatch probe](../rpc-error-dispatch/README.md) prerequisites,
build.sh and both clean locked Rust 1.95.0 ThinLTO builds. From root run

```sh
q=research/work-items/RE-012-i3911-lz4-decoder/rpc-error-cleanup
PYTHONPATH=work/lzproof/py python3 -B "$q/check.py" >work/lzproof/cleanup.log
cmp "$q/offline.log" work/lzproof/cleanup.log
```

## Evidence

Change types: non-ui

Test results: Two locked links agree on both complete FDE bodies and
the data below. Static only. Neither executable runs.

Proof of change: Previously the constructor, two anyhow drops and
boxed trait drop ended at a placement assumption. Trace all four
to the same compiled LazyLock destructor. The boxed slot at 0x6496918
selects 0x47752b0 which tests +8 for 2 and tail jumps with +16.
ELF range [0x47795c0,0x47796fc) reads the state at +32. Values 0 and
3 enter distinct 56-byte stride loops, 2 returns, and the remaining
branch calls panic_fmt. Four direct calls including the two cleanup
loops resolve to [0x477c5f0,0x477c6aa), inferred as BacktraceFrame
drop from the emitted symbol. Its inner stride is 72, with zero
capacity skipping release and tag 2 skipping the second nested buffer.
All four deallocator references across these bodies bind the same
slot as the outer RPC drops. The invalid state branch references the
60-byte message at 0x7e189e, Location at 0x6496ca8 and 86-byte
futex.rs path at 0x442e47. Compare the literal through its last
character only. The immediate 121 equals twice this length plus one.

Runtime logs: [offline.log](offline.log) includes both input bodies,
emitted fields, RIP destinations, raw records and dispatch checks.

## Comparison and limits

446/502 raw code bytes, 502/502 after placing the 14 emitted fields.
No masks. Four RELATIVE records including the path improve from
65 to 96/96 bytes given observed destinations. All 170 data bytes
agree directly. Each placed code byte flip and each changed relocation
addend breaks equality. The underlying allocator, panic routines and
unwind resume implementation are outside this result. Placement does
not predict layout. TypeId mismatch persists.

Retain existing node115-rsc-47795c0, node115-rsc-477c5f0 and
node115-lib-deplocation-6496ca8. Review literal, path and relocation
overlaps before registering data. No gate requested. Next verify the
actual exception tables selecting these cleanup paths.

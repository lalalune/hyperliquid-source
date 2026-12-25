# RE-002 #11391 · Can the release pair identify a GCC devirtualization flag?

Foundation, native C++ build provenance. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 7f21f18d2f99514a8d8d5c84635931ecb883bada. New probe MIT.
Uses installed libstdc++ 13 headers under their existing GCC terms.
bits/shared_ptr_base.h SHA-256 e54d404d50842656ad03236a166f8bdf0fdd6badd17708e1a9b1911fce33612f.

## Reproduce

From repository root with make fde-index outputs, Python 3.12.3 (assertions
enabled), Ubuntu GCC 13.3, binutils 2.42, rustc 1.95.0 bundled LLD 22.1.2
and system libc. Exact invocations in replay.py. Only static compilation,
linking and inspection. Neither executable runs.

    p=research/work-items/RE-002-node115-rocksdb-snappy-source-link/gcc13-release-dispatch
    python3 "$p/replay.py" > work/release.log
    cmp work/release.log "$p/results.txt"
    objdump -d --start-address=0x5d35070 --stop-address=0x5d35145 artifacts/node/115/hl-node

## Evidence

The parent source link already matches both dep-native-libraries-01 windows.
It did not isolate the effect of the set of virtual overrides visible to GCC.
results.txt retains raw complete FDEs at ELF VAs 0x5d35070 and 0x5d350c0
(file offset VA minus 0x1000), two direct caller edges inside the 0x5ff6a00
FDE and both dynamic slot identities. The hot function compares the count pair
with (1,1), clears both before disposal on equality and otherwise decrements
the strong count. Its last-use jump goes to the cold function. There the
indirect call through +16 at 0x5d3507b precedes the weak decrement through
+12 (load 0x5d3508a or locked xadd 0x5d350b5). Old weak count one selects
destruction through +24. Both bodies read __libc_single_threaded via the
GLIBC_2.32 import.

## Implementation and comparison

Address-taking forces GCC to emit both libstdc++ methods. At -O3 alone the
cold/hot sizes are 134/192 versus 76/133. Adding an unrelated derived class
and factory to the translation unit, discarded by linker GC, gives 209/209
raw equal at both -O2 and -O3. Without the extra class, disabling speculative
devirtualization at -O3 also gives 209/209. LLD places the first function and
GOT at known VAs and aligns the second itself. No operand masks or target
bytes in the build. The four inter-function padding bytes are excluded.
Moving the GOT eight bytes breaks both bodies at 0x5d35081 and 0x5d350da.

## Results and limitations

Keep all three viable candidates for this harness. The indirect calls alone
cannot justify adding a package override disabling speculation or choosing
-O2 over -O3 in the build plan. No inference about Rust LTO, exact historical
translation unit, runtime vtables, full ELF or new coverage. No registration
or gate requested. Next isolate stack protector selection using the repeated
libstdc++ string constructor clones.

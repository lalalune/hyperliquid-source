# RE-002 #11390 · Writer cleanup in Linux x86-64 node #115

Can an independent Rust model reproduce the strict signed guard and the
entire cleanup at 0x4c2b990? Base 45bdeafe4ff102700e1fd6186ba8396f6b380345.
ELF artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Evidence

Change types: non-ui

Test results: Reproduce from repository root with the existing #115 FDE index.
Python 3.12.3, pyelftools 0.32, Capstone 5.0.7, rustc 1.95.0
(59807616e), GNU binutils 2.42. Static offline analysis only.

    P=research/work-items/RE-002-node115-i11390-a
    (cd "$P" && sha256sum -c MANIFEST.sha256)
    python3 "$P/replay.py" >work/i11390-a.log && diff -u "$P/offline.log" work/i11390-a.log
    readelf -wf artifacts/node/115/hl-node | grep 'pc=0000000004c2b990'
    rustc +1.95.0 --crate-type lib --emit=obj -O "$P/probe.rs" -o work/probe.o
    objdump -dr work/probe.o

Proof of change: The catalogue still has five unqualified rust-core and one
rust-alloc window. RE-012-i3911-writer-iterator-cleanup already identified
the two callers and an equivalent signed predicate. Its retained body
compares against MIN+2 using JGE. RE-002-node115-core-drop-partials left
this window out. This build uses a signed capacity, an explicit sized
release, a cold active branch and an out-of-line writer stand-in. Rust
emits MIN+1 and JG, resolving offsets 6 and 17. Without the cold hint
the initial direct-call experiment used a push before the guard and JLE.
This is a sufficient codegen recipe. Original hints and type are unknown.

Runtime logs: [offline.log](offline.log) records target decoding, object
bytes, relocations, callers, hashes and corruption controls. GNU readelf
reports FDE 0026ba54 covering [0x4c2b990,0x4c2b9c9), agreeing with
index VA 0xf1292c and the 57-byte compiler symbol. Direct calls at
0x4c2f4f8 and 0x4caf142 enter its first instruction.

## Scope and placement

The word at +8 skips cleanup for signed MIN and MIN+1. Zero skips only
the free. Otherwise the pointer at +16 and word at +8 go to the sized
free with flags zero. Active paths tail-transfer with object+32.
The model assumes valid one-shot storage, positive allocated capacities
and a live writer on active paths. Other negative values have no inferred
valid Rust meaning. The writer array is opaque layout scaffolding.

Raw equality improves from 49 to 51 of 57. Only the object GOTPCREL
at +40 and PLT32 at +53 are excluded for 49/49 qualification. Each
uses four bytes and addend -4. Binding the allocator slot 0x64df4a0
(RELATIVE to 0x635de30) and writer 0x4c321d0 gives 57/57 without
masking. Destination hashes come from node115-native-w3-tls-0320 and
node115-fp-rejection-task-4c321d0. The replay checks those bodies
without rebuilding either. Changing one bit at each position fails
placement even inside the two fields.

[candidate.json](candidate.json) replaces the existing transport/rust-core
row only. No new extent, original type, downstream equivalence, registry
change or gate claim. The other four core windows remain open. An exploratory
64-byte Vec growth build at 0x144dd50 still reversed OR and MOV as in
RE-002-node115-dep-rust-alloc-raw-vec-proof and earns no alloc credit.

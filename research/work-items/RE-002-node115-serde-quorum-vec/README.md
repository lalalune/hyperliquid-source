# RE-002 node #115 quorum-vector readers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The two serde_core 1.0.229 VecVisitor functions over rmp-serde 1.3.0
ReadRefReader start at 0x58ca280 and 0x58cd140. Each spans one 826-byte
FDE. This extends the [previous partial comparison](../RE-001-node115-alt-hhq-vec-visitors-58ca280/README.md).
The two registered IDs in fp-orderbook-p03.json already cover these ranges.
There are no new ranges, component changes or gate claims.

## Evidence and reconstruction

The earlier build differs at nine non-relocation bytes in each function.
At offset +0x264 node #115 advances the element pointer by eight before
entering a cleanup loop with stride 104. The normal and continuation
calls via fields +0x27e and +0x2ed use 0x5b0d830, a destructor for the two
maps of a quorum. On another unwind edge the field +0x2d1 targets
0x5946e00, which consumes the whole tuple. The objects in this packet
reproduce those two distinct pointer conventions and the alignment nop.
The old unlinked object and the new one agree everywhere except offsets
612 through 621, including all 15 relocation positions.

The locked Rust vote-tracker model supplies the stand-ins
`(u64, HashHardQuorum<L1Hash>)` and `(u64, HashHardQuorum<AbciDigest>)`.
The build adds two by-value BTreeMap walks using its existing generic
walk function. These instantiate the two signature map iterators.
Before ThinLTO the Vec destructor and the visitor use separate rustc
codegen units. A compiler experiment retains the nested quorum
destructor as a call inside the tuple destructor in the Vec unit.
This leaves the local tuple destructor in the visitor unit available for
the independent unwind edge.

The compiler wrapper generates the inline advice from local unoptimized
IR, following LLVM 22's [inline replay format](https://raw.githubusercontent.com/llvm/llvm-project/release/22.x/llvm/lib/Analysis/ReplayInlineAdvisor.cpp).
It compares the unoptimized modules, verifies the selected codegen unit
contains both Vec drop instances, and uses the retained policy only for
that complete bitcode member. All other prelink archive members are
checked against Cargo's original rlib. rustc then performs its normal
ThinLTO import and machine code generation. No generated instructions,
object displacements or padding are edited. The policy is a reconstruction
experiment. The original build's inlining decisions and hash types remain
unknown.

## Results

Each candidate matches both readers among 20 same-length .text FDEs.
The assignment of the two names follows the earlier record for comparison
and remains ambiguous. Each of the two independent rustc symbols agrees
at 780 raw bytes and all 766 bytes outside compiler relocation fields.
The complete CFI programs and both 64-byte exception tables agree.
The CIE comparison excludes the four-byte personality pointer.

The comparison applies 13 measured destination assignments to 30
four-byte PLT32 and GOTPCREL calls, then compares all 1,652 bytes with
no exclusions. Seven assignments are shared between readers. Each
reader has three other destinations for the tuple decoder, growth slot
and vector destructor. Both growth slots resolve to 0x43bc210.
Target addresses were calibrated on #115. This does not independently
predict the original link map. Only the unplaced objects are supplied
for byte coverage. The verifier rejects omission of every field,
a shifted destination at each field and one bit flipped at every
non-relocation byte.

Eight out of nine distinct directly compared helper bodies agree outside
their own relocation fields, including both 3,068-byte tuple readers,
the quorum destructor and both 172-byte vector destructors. The
362-byte whole-tuple destructor at 0x5946e00 still differs at 243
non-relocation bytes in this build. A [different type model](../RE-001-node115-p08-l1map-pair-drop/README.md)
has separate evidence for that function. The allocator destinations and
unwind import are checked as edges only. This comparison leaves helper
link placement, transitive data, behavior and whole-ELF equivalence open.

## Replay

Use the repository's Linux x86-64 environment with rustc 1.95.0
(LLVM 22.1.2), cached Cargo dependencies, GNU ar and llvm-dis
(tested with 23.1.5). Each output directory must be fresh. No captured
or compiled application is run.

~~~sh
p=research/work-items/RE-002-node115-serde-quorum-vec
mkdir -p work
for name in quorum-a quorum-b
do
    bash "$p/build.sh" "work/$name"
    python3 -B "$p/rebuild.py" "work/$name" | cmp "$p/offline.log" -
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

An optional second build-script argument and the verifier's `--root`
option select the same materialized repository input tree. Only
`--write` regenerates this packet's bodies.bin and records.json.

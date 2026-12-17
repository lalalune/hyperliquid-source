# RE-001 #3906 host-IP collection lookup on #115

Linux x86-64 node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Worker part-foundation-07. Independently authored MIT Rust and replay.
The capture retains its original terms.

## Scope and evidence

The RE-014-host-ip-gates-115 proof stops successful admission at 0x1562c2d.
The standalone library implements override, prefix parsing and admission.
Its input_only_driver.rs exercises those boundaries via standard I/O.
The unit tests use the RE-014 smoke TSVs and tests/adversarial.rs supplies
additional cases. Cargo.lock has only this package. The new collection_step
in collection.rs needs only standard slice comparison. The packet driver passes
each query through read_ipv4 and admission before calling it.

Observed in offline.txt, using ELF VAs and the actual .eh_frame entry
0x1051428 corroborating work/index/node-115-fde.tsv, the caller spans
[0x1562670,0x1563a5c). Capstone consumed all 5100 bytes in 928 instructions.
The seed catalogue has no candidates. The parser call at 0x1562c17 targets
0x167ccb0. The successful path keeps the original pointer and length in
R14/R13 across that call under the callee-save convention. It checks the
pointer from stack +0x118 and branches to 0x1562def if null.

For a non-null node the loop takes a u16 count at +0x21a. Key pointer
and length loads start at +16 and +24 with stride 24. The indirect call at
0x1562cae resolves through GLOB_DAT 0x64dfb50 to memcmp. CMOVB bounds
the comparison by the shorter length. CMOVNE substitutes the sign-extended
comparison for the length difference on unequal prefixes. Positive continues
at 0x1562c90. Zero jumps to 0x1562d8d where RBP becomes the saved index.
Negative uses the current index and exhaustion uses count. Subtraction
with borrow goes to 0x1562e56, which saves the index at stack +0x80.
Otherwise the decremented word is stored and the pointer at node +0x220
+ 8*index feeds the 0x1562d2c backedge to 0x1562c61.

I interpret these as a single ordered tree search step with an internal
match, leaf gap, or child selection. Text order places 10.0.0.2 before
2.0.0.1. The names, height interpretation and safe slice API are inferred.
The sample includes empty and 11-key nodes, proper prefixes in both
directions, 15-byte input and heights 0, 1, 2 and u64::MAX. Extreme heights
are register controls only. No claim about actual maximum occupancy.

## Replay and limits

Run from the repository root with the versions in offline.txt.

```sh
p=research/work-items/RE-001-node115-part-foundation-07-proof
mkdir -p work/p07
make doctor >work/p07/doctor 2>&1
make verify >work/p07/verify 2>&1
cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-host-ip-gates/Cargo.toml --target-dir work/p07/target
python3 "$p/verify.py" >work/p07/replay
diff -u "$p/offline.txt" work/p07/replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

verify.py decodes the pinned caller and follows decoded operands and
branches on synthetic initialized memory from 0x1562c2d to the two exits
or the child backedge. It models only live flags and registers and supplies
memcmp's sign via the first differing unsigned bytes. It never executes
target code. An initial replay stopped on an unknown upper RCX after the
call. The verifier now fills dead upper bits on the CL write (only CL is
read before RCX is redefined). All 52 non-padding instructions in this
interval were visited across cases. Optimized Rust agreed on 1188/1188.
Flipping JNE to JE at 0x1562cde in a private byte buffer caused 820
disagreements, including a one-key exact match misclassified as a gap.

This extends behavioral evidence only. Null roots, allocation, mutation,
full traversal, network discovery, and whole-caller behavior remain open.
No compiler identity, normalization, byte registration or gate credit.

The initial make verify rejected an edit to lib.rs because the RE-014
manifest pins its digest. Restored lib.rs byte-for-byte. The integration
test and replay driver import collection.rs directly. It is not exported
from the pinned library.
Base revision for packet checks 84def82733afe92191af3414a7ad7e3c440596e8.

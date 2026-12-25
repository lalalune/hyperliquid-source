# RE-008 #3926 · Which tree iterator feeds the two wide voter collections?

Consensus, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 6678cb6ab33ac00f065c5ff38d2116eebd7cc8d0. MIT replay.
Rust alloc retains its upstream license.

## Reproduce

From repository root with Python 3.12.3, pyelftools 0.33, Capstone
5.0.7, GNU ar and rustc 1.95.0 (59807616e). Only rebuilt tests run.

```sh
export PYTHONPATH=work/elf3926
p=research/work-items/RE-008-node115-i3926-pair-a
z=$p/quorum-wide-iterator
w=$(bash "$p/quorum-drain-archive/build.sh")
python3 "$z/check.py" "$w" > "$w/trace"
cmp "$w/trace" "$z/trace.log"
"$w/tests" --test-threads=1
```

The sibling build and checker verify two builds and pinned parent
inputs including the independent vote probe. Six codegen units, PIE,
-O, checked overflow and import limit 80. No Cargo changes.

## Evidence and comparison

The earlier quorum comparison ended at the collector call operand.
Both calls from 0x28aa050 reference the same set projection in the
archive. Follow its +0x43 relocation to Vec specialization and that
body's +0x5d relocation to map Iter::next. The first two are separate
293 and 1038 byte bodies. On target both calls enter the same 1177
byte FDE at 0x22bdfa0. Its two E8s at 0x22be04d and 0x22be243
reach 0x238a120. These are original ELF VAs. The correspondence of
the intermediate bodies is inferred. Their boundaries differ.

For the final iterator 522/538 raw bytes agree. Place two PC32
locations and two GOTPCREL unwrap references with S+A-P. All 538
bytes agree without masking. Both locations include the identical
95-byte navigate.rs path plus terminator and distinct coordinates
534:47 and 161:36. RELATIVE entries confirm both path pointers and
the panic slot. Swapping records fails, as do 538 single-byte flips.
The first CIE comparison failed before resolving the indirect Rust
personality. Placing its PC32 reference through the verified slot
reproduces the CIE, complete 40-byte FDE and 16-byte LSDA.
trace.log retains inputs, calls and bytes. Two quorum tests pass.

No new registration or gate. The iterator already has dependency
coverage. This binds it to the same build as the voter caller and
destructor. Collector inlining, panic implementation, original private
types and whole-node identity remain open. Next check the reserve
and small-sort calls reached from this same projection.

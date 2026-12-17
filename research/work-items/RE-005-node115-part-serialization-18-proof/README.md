# RE-005 #3907 | Gossip response scalar record, serialization worker 18

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static offline analysis only. Base revision 9ec5f780ecdb112366fdb99e1096568d990782c7.

## What changed

The two existing RE-005-node115-serialization-codec-wave5 record windows each
had 570/602 matching bytes. Fresh compilation and placement reproduce 602/602
at both 0x2ce1730..0x2ce198a and 0x5aabd20..0x5aabf7a. These are candidates
to upgrade existing comparisons by 64 bytes total. No new extents, registry
edits, masks or gate changes. offline.log records the hashes and disassembly.

build.sh compiles the three existing MIT Wave 5 Rust harness inputs with
rustc 1.95.0. verify.py reads the saved ThinLTO ELF objects, including the
two data definitions in a separate object. It checks six actual PC-relative
FDE headers against the common CIE address, linear instruction coverage and
the two record functions' internal branch destinations. For each compiler
relocation it writes S + A - P with A = -4 into the original zero field.
The destination rules use no displacement from either measured record.

* Five PLT32 calls per body name the same demangled u64 decoder. Choose the
  nearer of the two 229-byte reader bodies authenticated against the linked
  cross-CGU comparison. These are 0x2cd7ac0 and 0x5821250 respectively.
* Two PC32 references per body resolve the compiler's 16-byte range object.
  There are 16 aligned matches. The separate outer option path loads its
  range at 0x5aac84a, branches on invalid markers at 0x5aac87a and stores
  rax at 0x5aacaa4. This independently selects 0x451270. The outer type
  names GossipStatus, while the record's inner type names Round.
* One PC32 reference per body resolves the compiler's 50-byte type string.
  Pair the two exact rodata occurrences with the two text bodies in ascending
  address order. This ordering and nearest-reader selection are placement
  hypotheses tested here, with no claim of a general linker rule. Swapping
  either duplicate, or selecting another equal range, fails for each body.

## Behavioral cross-check and limits

0x5aac886 calls the second record. Its fifth read at 0x5aabe33 reaches
0x5821250. The unsigned <=8 branch at 0x5821281 leads via the RELATIVE slot
0x64e6c38 to 0x58225c0. The short path commits pointer and length before
classification. For FF, subtracting 251 gives 4, above the last table index.
Both paths call 0x5822700 via 0x64e7f78 with found=12. Expected changes from
3 to 2 as length goes from eight to nine. The real probe reproduces consumed
6 versus 5 and charge 41 when FA is corrupted to FF in the optional value.
Two more rows cover invalid option FF at the marker limit and one below it.

The assigned lib.rs uses the local node115-u64-reader-state dependency.
probe.rs exposes its logical result, consumption and charge. The separate
reader adapter tests imported MIT code and is outside the active dependency
chain. The Wave 5 compiler harness uses a fixed-width stand-in for the
out-of-line u64 function. The comparison covers caller machine code with
the separately identified reader placements. It establishes neither the
stand-in's varint behavior nor byte identity of the logical API. Original
field units, full response behavior, runtime and whole-node identity remain
open. No target code ran.

## Replay from the root

Use Python 3.11+, pyelftools 0.32, Capstone 5.0.7, GNU c++filt and Rust
1.95.0 on Linux AMD64. tests.log retains the eight passing Rust tests.

```sh
P=research/work-items/RE-005-node115-part-serialization-18-proof
S=src/node115-gossip-response-record
make doctor
make verify
python3 "$P/verify.py" >work/replay18
cmp "$P/offline.log" work/replay18
for m in "$S" "$S/reader"; do
  cargo +1.95.0 test -j2 --offline --locked --manifest-path "$m/Cargo.toml" --target-dir work/cargo18 --quiet
done
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

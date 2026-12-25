# RE-008 #3928 · Nonempty signer tree iterator

Staking, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working and Rust reference a37b6668ebe2a2a0aa8883a0d26d0005ddebd19d.
Static ELF VAs. Parent MIT bridge and probe with the rustc 1.95.0
sysroot BTreeMap implementation under its existing license.

## Reproduce

From the repository root with assertions enabled, GNU binutils, Capstone
and the compiler in offline.log. The sibling recipe records input hashes,
compiles twice with ThinLTO and compares both logs. No target execution,
link or Cargo dependencies.

    make fde-index
    a=research/work-items/RE-008-staking-signer-rows-3dbfff0
    q=$a/signer-tree-step
    bash "$a/signer-sort-allocation/replay.sh" "$q/step.py" >work/step.log
    cmp work/step.log "$q/offline.log"
    (cd "$q" && sha256sum -c MANIFEST.sha256)

## Evidence

The four PLT32 calls from the compiled SpecFromIter agree with calls
at 0x3dc006f, 0x3dc0438, 0x3dc0676 and 0x3dc0696 to the same FDE
[0x3905690,0x3905a3a). Before this comparison the parent reported 769
differences excluding source fields. Raw full bodies differ at 797/938
bytes and after evaluating eight S-4-P fields at 781/938. No byte mask
or identity claim. The log preserves both bodies, placements and paired
instructions in hex offsets from entry.

The new static graph walk pairs 146 instruction positions for nonzero
remaining length at +0x40, including both failure exits. It follows
direct jumps, skips nops, compares both successors of each conditional
with reversal for complementary conditions and checks RIP destinations.
Other ordinary instructions require identical encodings except one
zero propagation. The lazy cursor path stores 16 zero bytes through
rax at +0x1cc. Rust reloads the two cleared words, while #115 clears
r14 and rax directly. Subsequent comparisons overwrite flags before
use. Assumes exclusive valid iterator storage and ordinary Rust ABI.

The cursor advances within a leaf or ascends through parent pointers,
reading a u16 parent index at +0x13c and comparing with the parent
count at +0x13e. The ascent releases 320 or 416 bytes depending on
height. Descent from an internal key starts at +0x148 + index*8 and
then uses +0x140. The result stores node, height and index before
committing the next cursor. Both panic references resolve through
0x64df830. The complete 24-byte Location records and referenced
95-byte navigate.rs filename agree at lines 600 and 198, including
RELATIVE addends for the filename pointers. Seven changes to branches,
initialization, index, cursor and panic references fail comparison.

## Limits

The zero-count edge is checked only to its successor. Next compare
that cleanup graph including terminal free order. Allocator and panic
bodies, unwind equivalence, global linkage and complete staking identity
remain open. No gate or byte-window registration requested.

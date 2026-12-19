# RE-008 #3928 · pending withdrawal updates at 0x3d6b810

Staking. Sole target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree def114e978adc02df0d29cac994c5baefd38d1a0. Static analysis.
All addresses below are ELF VAs with exclusive ends.

## Question and observations

The MIT RE-008-staking-drain-collect-3d70460 packet matched the collector
but left its 1046-byte iterator at 987. Can the same build reproduce
the pending update and its collector? The two calls at 0x3d7047f and
0x3d70606 both enter [0x3d6b810,0x3d6bc26). The drain at 0x3c3b790
calls this collector at 0x3c3b87f before a different balance stage at
0x3c3b8c2. This is a bounded caller chain.

The iterator consumes a 32-byte row from the current batch or releases
the empty allocation. At 0x3d6b883 it checks for exhausted outer tag
three, then distinguishes the ring (two) from the tree. The ring steps
by 40 bytes. Calls to 0x390ae50 consume tree rows. The compressed
state includes another optional inner iterator at +104. At 0x3d6b995
the update takes the map at +136 and copies a 20-byte key from row +8.
The calls at 0x3d6b9be and 0x3d6b9c6 obtain a defaultable entry.
At 0x3d6b9d1 an unsigned borrow leads to a zero amount and an event
through slot 0x64e4ea8 with argument zero and record 0x6487478.
The second word decrements with saturation. The removal call is at
0x3d6ba17. The candidate interprets the words as pending amount and
count. Even a shortfall emits the row for later balance processing.

## Reproduction

From the repository root with Python 3, pyelftools and Rust 1.95.0.
The verifier composes src/node115-base/src/l1_map.rs with probe.rs
and the allocator ABI fragment. Only the independently compiled bounds
program runs, using the system allocator and a recording sink. The
probe and tests adapt the MIT drain packet, with an explicit report
record following RE-008-staking-reward-rows-3dce3c0. These packets
also supply the peer and primary comparators. No Cargo graph is needed.

~~~sh
p=research/work-items/RE-008-staking-pending-step-3d6b810
elf=artifacts/node/115/hl-node
sha256sum "$elf"
objdump -d -Mintel --start-address=0x3d6b810 --stop-address=0x3d6bc26 "$elf"
objdump -d -Mintel --start-address=0x3d70460 --stop-address=0x3d70750 "$elf"
python3 -B "$p/census.py" >work/pending-step.log
cmp "$p/offline.log" work/pending-step.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
make fde-index
python3 -m pytest -q tests/test_node115_staking_withdrawal_queue.py
~~~

## Comparison and limitations

Removing the inline hint on Buckets::next permits the 16-unit ThinLTO
build to reproduce the iterator. Restoring the hint yields 987 bytes.
census.json records exact compiler arguments, source hashes, original
STT_FUNC bytes, placed bytes, all RELA entries, report record, CFI,
caller edges, controls and gaps. bodies.bin is the raw compiler section.
One new rust-core Inspect specialization with an inlined staking closure.
999/1046 positions agree raw and 1046/1046 after placement. Only 12
four-byte object fields use S + A - P with addend -4. PLT32 binds two
tree steps, entry, default and removal. GOTPCREL binds five frees and
the report slot. PC32 binds the 24-byte report record. Its file reference
resolves to l1/src/qtys/impl_wei.rs, line 6 column 1. CFI is compared
with frame links, personality, LSDA pointers and padding handled separately.

Two builds agree. The checker rejects shifted destinations, single-byte
low-bit flips, shifted entry, truncation and extension. Only this FDE
matches outside the relocation fields. The three Rust cases cover empty
buckets and growth, wrapped ring and tree traversal, and shortfalls with
zero-count removal. They test the candidate only.

The collector 0x3d70460, cleanup 0x3d904b0, entry 0x3cd4de0 and removal
0x3ce7f00 place in the same build without new credit. Tree step 0x390ae50
still differs in 769 non-field positions at equal length 938. Default
0x3f153c0 is 275 versus 256 bytes. Report and allocator implementations,
full time key, linked layout, vtables and component denominator remain
open. No gate change. Next resolve the 0x3d5dfb0 balance debit cleanup.
